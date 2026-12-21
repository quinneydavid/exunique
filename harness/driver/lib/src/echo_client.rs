//! HTTP client for the echo origin control port (`POST /reset`, `GET /log`) and JSON log parser.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use safereq_support::base64;

use crate::classify::EchoCapture;

const CONTROL_CONNECT_TIMEOUT_SECS: u64 = 3;
const CONTROL_IO_TIMEOUT_SECS: u64 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EchoClientError {
    Unreachable(String),
    Protocol(String),
}

pub fn reset(addrs: &[SocketAddr]) -> Result<(), EchoClientError> {
    let mut stream = connect_any(addrs)?;
    let io_timeout = Duration::from_secs(CONTROL_IO_TIMEOUT_SECS);
    let _ = stream.set_read_timeout(Some(io_timeout));
    let _ = stream.set_write_timeout(Some(io_timeout));

    let req = b"POST /reset HTTP/1.1\r\nHost: echo-control\r\nConnection: close\r\n\r\n";
    write_all_retry(&mut stream, req)
        .map_err(|e| EchoClientError::Unreachable(format!("echo /reset write failed: {}", e)))?;
    let _ = stream.flush();

    let resp = read_to_eof(&mut stream)
        .map_err(|e| EchoClientError::Unreachable(format!("echo /reset read failed: {}", e)))?;
    let status = parse_status_code(&resp)
        .ok_or_else(|| EchoClientError::Protocol("echo /reset returned invalid HTTP response".to_string()))?;
    if status != 204 && status != 200 {
        return Err(EchoClientError::Protocol(format!(
            "echo /reset returned HTTP {}",
            status
        )));
    }
    Ok(())
}

pub fn get_log(addrs: &[SocketAddr]) -> Result<Vec<EchoCapture>, EchoClientError> {
    let mut stream = connect_any(addrs)?;
    let io_timeout = Duration::from_secs(CONTROL_IO_TIMEOUT_SECS);
    let _ = stream.set_read_timeout(Some(io_timeout));
    let _ = stream.set_write_timeout(Some(io_timeout));

    let req = b"GET /log HTTP/1.1\r\nHost: echo-control\r\nConnection: close\r\n\r\n";
    write_all_retry(&mut stream, req)
        .map_err(|e| EchoClientError::Unreachable(format!("echo /log write failed: {}", e)))?;
    let _ = stream.flush();

    let resp = read_to_eof(&mut stream)
        .map_err(|e| EchoClientError::Unreachable(format!("echo /log read failed: {}", e)))?;
    let status = parse_status_code(&resp)
        .ok_or_else(|| EchoClientError::Protocol("echo /log returned invalid HTTP response".to_string()))?;
    if status != 200 {
        return Err(EchoClientError::Protocol(format!(
            "echo /log returned HTTP {}",
            status
        )));
    }
    let sep = find_subslice(&resp, b"\r\n\r\n")
        .ok_or_else(|| EchoClientError::Protocol("echo /log response missing header terminator".to_string()))?;
    let body = std::str::from_utf8(&resp[sep + 4..])
        .map_err(|_| EchoClientError::Protocol("echo /log body is not UTF-8".to_string()))?;
    parse_log_json(body).map_err(EchoClientError::Protocol)
}

fn connect_any(addrs: &[SocketAddr]) -> Result<TcpStream, EchoClientError> {
    let mut last_err = String::from("no addresses");
    for addr in addrs {
        match TcpStream::connect_timeout(addr, Duration::from_secs(CONTROL_CONNECT_TIMEOUT_SECS)) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = format!("{}: {}", addr, e),
        }
    }
    Err(EchoClientError::Unreachable(format!(
        "failed to connect to echo control: {}",
        last_err
    )))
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

fn read_to_eof<R: Read>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut scratch = [0u8; 8192];
    loop {
        match reader.read(&mut scratch) {
            Ok(0) => return Ok(out),
            Ok(n) => out.extend_from_slice(&scratch[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn parse_status_code(resp: &[u8]) -> Option<u16> {
    let nl = find_byte(resp, b'\n')?;
    let mut line = &resp[..nl];
    if let Some(rest) = line.strip_suffix(b"\r") {
        line = rest;
    }
    let sp1 = find_byte(line, b' ')?;
    let rest = &line[sp1 + 1..];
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
    Some(code)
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

/// Parses `[{"conn":1,"seq":0,"complete":true,"b64":"..."}]` into `Vec<EchoCapture>`.
pub fn parse_log_json(input: &str) -> Result<Vec<EchoCapture>, String> {
    let mut p = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    p.skip_ws();
    p.expect_byte(b'[')?;
    p.skip_ws();
    let mut out = Vec::new();
    if p.peek() == Some(b']') {
        p.pos += 1;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err("trailing tokens after JSON array".to_string());
        }
        return Ok(out);
    }
    loop {
        p.skip_ws();
        out.push(p.parse_capture_obj()?);
        p.skip_ws();
        match p.peek() {
            Some(b',') => {
                p.pos += 1;
            }
            Some(b']') => {
                p.pos += 1;
                break;
            }
            _ => return Err("expected ',' or ']' in echo log JSON".to_string()),
        }
    }
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err("trailing tokens after JSON array".to_string());
    }
    Ok(out)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn peek(&self) -> Option<u8> {
        if self.pos < self.bytes.len() {
            Some(self.bytes[self.pos])
        } else {
            None
        }
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_byte(&mut self, want: u8) -> Result<(), String> {
        match self.peek() {
            Some(b) if b == want => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(format!(
                "expected '{}' at byte offset {}",
                want as char, self.pos
            )),
        }
    }

    fn parse_capture_obj(&mut self) -> Result<EchoCapture, String> {
        self.expect_byte(b'{')?;
        let mut conn: Option<u64> = None;
        let mut seq: Option<u64> = None;
        let mut complete: Option<bool> = None;
        let mut b64: Option<String> = None;

        self.skip_ws();
        if self.peek() != Some(b'}') {
            loop {
                self.skip_ws();
                let key = self.parse_string()?;
                self.skip_ws();
                self.expect_byte(b':')?;
                self.skip_ws();
                match key.as_str() {
                    "conn" => conn = Some(self.parse_u64()?),
                    "seq" => seq = Some(self.parse_u64()?),
                    "complete" => complete = Some(self.parse_bool()?),
                    "b64" => b64 = Some(self.parse_string()?),
                    _ => self.skip_value(0)?,
                }
                self.skip_ws();
                match self.peek() {
                    Some(b',') => {
                        self.pos += 1;
                    }
                    Some(b'}') => break,
                    _ => return Err("expected ',' or '}' in capture object".to_string()),
                }
            }
        }
        self.expect_byte(b'}')?;

        let conn = conn.ok_or_else(|| "missing 'conn' in capture JSON".to_string())?;
        let seq = seq.ok_or_else(|| "missing 'seq' in capture JSON".to_string())?;
        let complete = complete.ok_or_else(|| "missing 'complete' in capture JSON".to_string())?;
        let b64 = b64.ok_or_else(|| "missing 'b64' in capture JSON".to_string())?;
        let bytes = base64::decode(&b64)
            .map_err(|e| format!("invalid base64 in capture JSON: {}", e))?;

        Ok(EchoCapture {
            conn,
            seq,
            complete,
            bytes,
        })
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                if self.pos >= self.bytes.len() {
                    return Err("unterminated JSON string escape".to_string());
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        let ch = char::from_u32(code as u32)
                            .ok_or_else(|| format!("invalid JSON \\u{:04X}", code))?;
                        out.push(ch);
                    }
                    _ => return Err(format!("invalid JSON escape '\\{}'", esc as char)),
                }
            } else if b < 0x20 {
                return Err("unescaped control character in JSON string".to_string());
            } else if b < 0x80 {
                out.push(b as char);
            } else {
                let start = self.pos - 1;
                let rest = std::str::from_utf8(&self.bytes[start..])
                    .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                let ch = rest.chars().next().unwrap();
                out.push(ch);
                self.pos = start + ch.len_utf8();
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("incomplete \\uXXXX escape".to_string());
        }
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self.bytes[self.pos];
            self.pos += 1;
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err("invalid hex digit in \\uXXXX escape".to_string()),
            };
            val = (val << 4) | d;
        }
        Ok(val)
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        let start = self.pos;
        let mut acc: u64 = 0;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
                acc = acc
                    .checked_mul(10)
                    .and_then(|v| v.checked_add((b - b'0') as u64))
                    .ok_or_else(|| "integer overflow in JSON".to_string())?;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected integer at byte offset {}", start));
        }
        Ok(acc)
    }

    fn parse_bool(&mut self) -> Result<bool, String> {
        if self.bytes[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Ok(true)
        } else if self.bytes[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err(format!("expected boolean at byte offset {}", self.pos))
        }
    }

    fn skip_value(&mut self, depth: usize) -> Result<(), String> {
        if depth > 16 {
            return Err("JSON nesting too deep".to_string());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'"') => {
                let _ = self.parse_string()?;
                Ok(())
            }
            Some(b'{') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_ws();
                    let _ = self.parse_string()?;
                    self.skip_ws();
                    self.expect_byte(b':')?;
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => return Err("malformed skipped JSON object".to_string()),
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => return Err("malformed skipped JSON array".to_string()),
                    }
                }
            }
            Some(b't') => {
                let _ = self.parse_bool()?;
                Ok(())
            }
            Some(b'f') => {
                let _ = self.parse_bool()?;
                Ok(())
            }
            Some(b'n') => {
                if self.bytes[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(())
                } else {
                    Err("invalid JSON literal".to_string())
                }
            }
            Some(b'-' | b'0'..=b'9') => {
                while let Some(b) = self.peek() {
                    if b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.' | b'e' | b'E') {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                Ok(())
            }
            _ => Err(format!("unexpected JSON token at byte offset {}", self.pos)),
        }
    }
}
