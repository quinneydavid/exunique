//! Upstream HTTP/1.1 response relay (shell code; responses are out of SafeReq's profile scope).
//!
//! Relays upstream responses verbatim to the client except that in each response head,
//! `connection`, `keep-alive`, and `proxy-connection` field lines are dropped (case-insensitively)
//! and `connection: close\r\n` is added as the last field line.

use std::io::{self, ErrorKind, Read, Write};

/// Maximum size of a single response head (status line + headers + empty line).
pub const MAX_HEAD_BYTES: usize = 64 * 1024;

/// Maximum number of 1xx interim responses relayed before the final response.
pub const MAX_INTERIM_RESPONSES: usize = 8;

const MAX_CHUNK_LINE_BYTES: usize = 64 * 1024;
const MAX_TRAILER_BYTES: usize = 64 * 1024;
const IO_BUF_SIZE: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayError {
    /// Upstream timed out before any response byte was sent to the client (-> 504).
    TimeoutBeforeSend,
    /// Upstream failed or sent an invalid response before anything was sent to the client (-> 502).
    BadGatewayBeforeSend(String),
    /// An error occurred after bytes were already sent to the client (cannot send an error response).
    AfterSend(String),
}

impl RelayError {
    pub fn detail(&self) -> &str {
        match self {
            RelayError::TimeoutBeforeSend => "timeout",
            RelayError::BadGatewayBeforeSend(s) => s.as_str(),
            RelayError::AfterSend(s) => s.as_str(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContentLengthState {
    None,
    Valid(u64),
    Invalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyFraming {
    None,
    Length(u64),
    Chunked,
    CloseDelimited,
}

struct ParsedHead {
    status: u16,
    wire: Vec<u8>,
    last_te: Option<String>,
    content_length: ContentLengthState,
}

struct BufferedReader<R> {
    inner: R,
    buf: Vec<u8>,
    pos: usize,
    scratch: Vec<u8>,
}

impl<R: Read> BufferedReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            buf: Vec::new(),
            pos: 0,
            scratch: vec![0u8; IO_BUF_SIZE],
        }
    }

    fn read_more(&mut self, sent_any: bool) -> Result<usize, RelayError> {
        loop {
            match self.inner.read(&mut self.scratch) {
                Ok(n) => {
                    if n > 0 {
                        self.buf.extend_from_slice(&self.scratch[..n]);
                    }
                    return Ok(n);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(map_read_error(sent_any, &e)),
            }
        }
    }

    /// Reads one line up to and including `\n` (accepts `\r\n` or bare `\n`), bounded by `max_len`.
    /// Returns `Ok(None)` on clean EOF when zero bytes of the line have been read.
    fn read_line(&mut self, max_len: usize, sent_any: bool) -> Result<Option<Vec<u8>>, RelayError> {
        loop {
            let unread = &self.buf[self.pos..];
            if let Some(idx) = find_byte(unread, b'\n') {
                let line_len = idx + 1;
                if line_len > max_len {
                    return Err(bad_gateway_or_after(sent_any, "response head exceeds limit"));
                }
                let line = self.buf[self.pos..self.pos + line_len].to_vec();
                self.pos += line_len;
                if self.pos == self.buf.len() {
                    self.buf.clear();
                    self.pos = 0;
                }
                return Ok(Some(line));
            }
            if unread.len() >= max_len {
                return Err(bad_gateway_or_after(sent_any, "response head exceeds limit"));
            }
            if self.pos > 0 {
                let remaining = self.buf.len() - self.pos;
                self.buf.copy_within(self.pos.., 0);
                self.buf.truncate(remaining);
                self.pos = 0;
            }
            let n = self.read_more(sent_any)?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Err(bad_gateway_or_after(sent_any, "unexpected EOF in response head"));
            }
        }
    }
}

/// Relays one HTTP/1.1 response (including any 1xx interim responses) from `upstream` to `client`.
/// Returns the final HTTP status code on success.
pub fn relay<R: Read, W: Write>(
    upstream: R,
    client: &mut W,
    request_method: &[u8],
) -> Result<u16, RelayError> {
    relay_with(upstream, client, request_method, false)
}

/// As [`relay`]; with `drop_100`, upstream `100 Continue` interim responses are read and dropped
/// (the hop already sent the client its own), other 1xx responses are still relayed.
pub fn relay_with<R: Read, W: Write>(
    upstream: R,
    client: &mut W,
    request_method: &[u8],
    drop_100: bool,
) -> Result<u16, RelayError> {
    let mut reader = BufferedReader::new(upstream);
    let mut sent_any = false;
    let mut interims = 0usize;

    loop {
        let head = read_head(&mut reader, sent_any)?;
        if head.status < 200 {
            if interims >= MAX_INTERIM_RESPONSES {
                return Err(bad_gateway_or_after(sent_any, "too many 1xx interim responses"));
            }
            interims += 1;
            if drop_100 && head.status == 100 {
                continue;
            }
            write_all_client(client, &head.wire)?;
            let _ = client.flush();
            sent_any = true;
            continue;
        }

        let no_body = request_method == b"HEAD" || head.status == 204 || head.status == 304;
        let is_chunked = head.last_te.as_deref() == Some("chunked");

        let framing = if no_body {
            BodyFraming::None
        } else if is_chunked {
            BodyFraming::Chunked
        } else if head.last_te.is_some() {
            // RFC 9112 §6.3 (4): a transfer coding other than chunked last means the body runs to the
            // close, whatever content-length says.
            BodyFraming::CloseDelimited
        } else {
            match head.content_length {
                ContentLengthState::Invalid => {
                    return Err(bad_gateway_or_after(
                        sent_any,
                        "invalid or conflicting content-length",
                    ));
                }
                ContentLengthState::Valid(n) => BodyFraming::Length(n),
                ContentLengthState::None => BodyFraming::CloseDelimited,
            }
        };

        write_all_client(client, &head.wire)?;
        let _ = client.flush();
        sent_any = true;

        match framing {
            BodyFraming::None => {}
            BodyFraming::Length(n) => relay_exact(&mut reader, client, n)?,
            BodyFraming::Chunked => relay_chunked(&mut reader, client)?,
            BodyFraming::CloseDelimited => relay_to_eof(&mut reader, client)?,
        }
        let _ = client.flush();
        return Ok(head.status);
    }
}

fn read_head<R: Read>(
    reader: &mut BufferedReader<R>,
    sent_any: bool,
) -> Result<ParsedHead, RelayError> {
    let mut head_bytes = 0usize;
    let status_line = match reader.read_line(MAX_HEAD_BYTES, sent_any)? {
        Some(line) => line,
        None => {
            return Err(bad_gateway_or_after(
                sent_any,
                "upstream closed before response head",
            ));
        }
    };
    head_bytes += status_line.len();

    let status = match parse_status_line(strip_eol(&status_line)) {
        Some(s) => s,
        None => return Err(bad_gateway_or_after(sent_any, "invalid response status line")),
    };

    let mut wire = Vec::with_capacity(status_line.len() + 64);
    wire.extend_from_slice(&status_line);

    let mut last_te: Option<String> = None;
    let mut content_length = ContentLengthState::None;
    let mut last_dropped = false;

    loop {
        let rem = MAX_HEAD_BYTES - head_bytes;
        let line = match reader.read_line(rem, sent_any)? {
            Some(l) => l,
            None => {
                return Err(bad_gateway_or_after(
                    sent_any,
                    "unexpected EOF in response head",
                ));
            }
        };
        head_bytes += line.len();
        let content = strip_eol(&line);
        if content.is_empty() {
            break;
        }
        if content[0] == b' ' || content[0] == b'\t' {
            if !last_dropped {
                wire.extend_from_slice(&line);
            }
            continue;
        }
        let Some(colon) = find_byte(content, b':') else {
            return Err(bad_gateway_or_after(sent_any, "malformed response header line"));
        };
        let name = &content[..colon];
        if name.is_empty() {
            return Err(bad_gateway_or_after(sent_any, "empty response header name"));
        }
        let value = &content[colon + 1..];

        if eq_ignore_ascii_case(name, b"connection")
            || eq_ignore_ascii_case(name, b"keep-alive")
            || eq_ignore_ascii_case(name, b"proxy-connection")
        {
            last_dropped = true;
            continue;
        }

        last_dropped = false;
        wire.extend_from_slice(&line);

        if eq_ignore_ascii_case(name, b"transfer-encoding") {
            update_last_te(&mut last_te, value);
        } else if eq_ignore_ascii_case(name, b"content-length") {
            update_content_length(&mut content_length, value);
        }
    }

    wire.extend_from_slice(b"connection: close\r\n\r\n");

    Ok(ParsedHead {
        status,
        wire,
        last_te,
        content_length,
    })
}

fn relay_exact<R: Read, W: Write>(
    reader: &mut BufferedReader<R>,
    client: &mut W,
    mut remaining: u64,
) -> Result<(), RelayError> {
    let avail = reader.buf.len() - reader.pos;
    if avail > 0 && remaining > 0 {
        let take = (avail as u64).min(remaining) as usize;
        write_all_client(client, &reader.buf[reader.pos..reader.pos + take])?;
        reader.pos += take;
        if reader.pos == reader.buf.len() {
            reader.buf.clear();
            reader.pos = 0;
        }
        remaining -= take as u64;
    }

    while remaining > 0 {
        let want = (reader.scratch.len() as u64).min(remaining) as usize;
        let n = loop {
            match reader.inner.read(&mut reader.scratch[..want]) {
                Ok(n) => break n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(RelayError::AfterSend(format!(
                        "upstream read error in body: {}",
                        e
                    )));
                }
            }
        };
        if n == 0 {
            return Err(RelayError::AfterSend(
                "unexpected EOF in content-length response body".to_string(),
            ));
        }
        write_all_client(client, &reader.scratch[..n])?;
        remaining -= n as u64;
    }
    Ok(())
}

fn relay_chunked<R: Read, W: Write>(
    reader: &mut BufferedReader<R>,
    client: &mut W,
) -> Result<(), RelayError> {
    loop {
        let line = match reader.read_line(MAX_CHUNK_LINE_BYTES, true)? {
            Some(l) => l,
            None => {
                return Err(RelayError::AfterSend(
                    "unexpected EOF in chunked response body".to_string(),
                ));
            }
        };
        let size = match parse_chunk_size(strip_eol(&line)) {
            Some(s) => s,
            None => {
                return Err(RelayError::AfterSend(
                    "invalid chunk size in upstream response".to_string(),
                ));
            }
        };
        write_all_client(client, &line)?;
        if size == 0 {
            let mut trailer_bytes = 0usize;
            loop {
                let rem = MAX_TRAILER_BYTES - trailer_bytes;
                let tline = match reader.read_line(rem, true)? {
                    Some(l) => l,
                    None => {
                        return Err(RelayError::AfterSend(
                            "unexpected EOF in chunked response trailers".to_string(),
                        ));
                    }
                };
                trailer_bytes += tline.len();
                write_all_client(client, &tline)?;
                if strip_eol(&tline).is_empty() {
                    return Ok(());
                }
            }
        }
        relay_exact(reader, client, size)?;
        let eol = match reader.read_line(2, true)? {
            Some(l) => l,
            None => {
                return Err(RelayError::AfterSend(
                    "unexpected EOF after chunk data".to_string(),
                ));
            }
        };
        if !strip_eol(&eol).is_empty() {
            return Err(RelayError::AfterSend(
                "missing line ending after chunk data".to_string(),
            ));
        }
        write_all_client(client, &eol)?;
    }
}

fn relay_to_eof<R: Read, W: Write>(
    reader: &mut BufferedReader<R>,
    client: &mut W,
) -> Result<(), RelayError> {
    if reader.pos < reader.buf.len() {
        write_all_client(client, &reader.buf[reader.pos..])?;
        reader.buf.clear();
        reader.pos = 0;
    }
    loop {
        match reader.inner.read(&mut reader.scratch) {
            Ok(0) => return Ok(()),
            Ok(n) => write_all_client(client, &reader.scratch[..n])?,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(RelayError::AfterSend(format!(
                    "upstream read error in close-delimited body: {}",
                    e
                )));
            }
        }
    }
}

fn write_all_client<W: Write>(client: &mut W, mut data: &[u8]) -> Result<(), RelayError> {
    while !data.is_empty() {
        match client.write(data) {
            Ok(0) => {
                return Err(RelayError::AfterSend(
                    "client write returned 0 bytes".to_string(),
                ));
            }
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(RelayError::AfterSend(format!(
                    "client write error: {}",
                    e
                )));
            }
        }
    }
    Ok(())
}

fn map_read_error(sent_any: bool, err: &io::Error) -> RelayError {
    if sent_any {
        RelayError::AfterSend(format!("upstream read error: {}", err))
    } else if matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) {
        RelayError::TimeoutBeforeSend
    } else {
        RelayError::BadGatewayBeforeSend(format!("upstream read error: {}", err))
    }
}

fn bad_gateway_or_after(sent_any: bool, msg: &str) -> RelayError {
    if sent_any {
        RelayError::AfterSend(msg.to_string())
    } else {
        RelayError::BadGatewayBeforeSend(msg.to_string())
    }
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

fn strip_eol(line: &[u8]) -> &[u8] {
    let line = match line.strip_suffix(b"\n") {
        Some(rest) => rest,
        None => line,
    };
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

fn parse_status_line(line: &[u8]) -> Option<u16> {
    let rest = line.strip_prefix(b"HTTP/")?;
    let sp = find_byte(rest, b' ')?;
    if sp == 0 {
        return None;
    }
    let after_sp = &rest[sp + 1..];
    if after_sp.len() < 3 {
        return None;
    }
    let code_bytes = &after_sp[..3];
    if after_sp.len() > 3 && after_sp[3] != b' ' {
        return None;
    }
    let mut status: u16 = 0;
    for &b in code_bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        status = status * 10 + (b - b'0') as u16;
    }
    if !(100..=599).contains(&status) {
        return None;
    }
    Some(status)
}

fn update_last_te(last_te: &mut Option<String>, value: &[u8]) {
    for part in value.split(|&b| b == b',') {
        let trimmed = trim_ows(part);
        if !trimmed.is_empty() {
            let mut lower = String::with_capacity(trimmed.len());
            for &b in trimmed {
                lower.push(b.to_ascii_lowercase() as char);
            }
            *last_te = Some(lower);
        }
    }
}

fn update_content_length(state: &mut ContentLengthState, value: &[u8]) {
    if *state == ContentLengthState::Invalid {
        return;
    }
    let mut saw_any = false;
    for part in value.split(|&b| b == b',') {
        let trimmed = trim_ows(part);
        if trimmed.is_empty() {
            *state = ContentLengthState::Invalid;
            return;
        }
        let Some(val) = parse_u64_strict(trimmed) else {
            *state = ContentLengthState::Invalid;
            return;
        };
        saw_any = true;
        match *state {
            ContentLengthState::None => *state = ContentLengthState::Valid(val),
            ContentLengthState::Valid(prev) if prev == val => {}
            _ => {
                *state = ContentLengthState::Invalid;
                return;
            }
        }
    }
    if !saw_any {
        *state = ContentLengthState::Invalid;
    }
}

fn parse_u64_strict(bytes: &[u8]) -> Option<u64> {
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
