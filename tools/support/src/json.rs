//! A minimal JSON writer.
//!
//! Strings are written from raw bytes: valid UTF-8 sequences are copied as-is with JSON escaping
//! (`\"`, `\\`, and control characters `0x00..=0x1F` as `\u00XX`), and any byte that is not part
//! of a valid UTF-8 sequence is written as U+FFFD (`\u{FFFD}`).

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    ObjectKey { first: bool },
    ObjectValue,
    Array { first: bool },
}

pub struct JsonWriter {
    out: String,
    stack: Vec<State>,
}

impl JsonWriter {
    pub fn new() -> JsonWriter {
        JsonWriter { out: String::new(), stack: Vec::new() }
    }

    pub fn finish(self) -> String {
        self.out
    }

    fn before_value(&mut self) {
        if let Some(top) = self.stack.last_mut() {
            match top {
                State::Array { first } => {
                    if !*first {
                        self.out.push(',');
                    }
                    *first = false;
                }
                State::ObjectValue => {
                    *top = State::ObjectKey { first: false };
                }
                State::ObjectKey { .. } => {}
            }
        }
    }

    pub fn begin_object(&mut self) {
        self.before_value();
        self.out.push('{');
        self.stack.push(State::ObjectKey { first: true });
    }

    pub fn end_object(&mut self) {
        self.stack.pop();
        self.out.push('}');
    }

    pub fn begin_array(&mut self) {
        self.before_value();
        self.out.push('[');
        self.stack.push(State::Array { first: true });
    }

    pub fn end_array(&mut self) {
        self.stack.pop();
        self.out.push(']');
    }

    pub fn key(&mut self, name: &str) {
        if let Some(top) = self.stack.last_mut() {
            if let State::ObjectKey { first } = top {
                if !*first {
                    self.out.push(',');
                }
                *top = State::ObjectValue;
            }
        }
        write_escaped_bytes(&mut self.out, name.as_bytes());
        self.out.push(':');
    }

    pub fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }

    pub fn bytes(&mut self, b: &[u8]) {
        self.before_value();
        write_escaped_bytes(&mut self.out, b);
    }

    pub fn u64(&mut self, n: u64) {
        self.before_value();
        self.out.push_str(&n.to_string());
    }

    pub fn i64(&mut self, n: i64) {
        self.before_value();
        self.out.push_str(&n.to_string());
    }

    pub fn bool(&mut self, b: bool) {
        self.before_value();
        self.out.push_str(if b { "true" } else { "false" });
    }

    pub fn null(&mut self) {
        self.before_value();
        self.out.push_str("null");
    }
}

fn write_escaped_bytes(out: &mut String, bytes: &[u8]) {
    out.push('"');
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i];
        if b0 < 0x80 {
            match b0 {
                b'"' => out.push_str("\\\""),
                b'\\' => out.push_str("\\\\"),
                0x00..=0x1F => {
                    out.push_str("\\u00");
                    out.push(hex_lower(b0 >> 4));
                    out.push(hex_lower(b0 & 0x0F));
                }
                _ => out.push(b0 as char),
            }
            i += 1;
            continue;
        }
        if let Some(len) = valid_utf8_len(bytes, i) {
            let s = std::str::from_utf8(&bytes[i..i + len]).unwrap();
            out.push_str(s);
            i += len;
        } else {
            out.push('\u{FFFD}');
            i += 1;
        }
    }
    out.push('"');
}

fn hex_lower(nibble: u8) -> char {
    let n = nibble & 0x0F;
    if n < 10 { (b'0' + n) as char } else { (b'a' + (n - 10)) as char }
}

/// If `bytes[i..]` begins with a valid RFC 3629 multi-byte UTF-8 sequence, returns its length (2..=4).
fn valid_utf8_len(bytes: &[u8], i: usize) -> Option<usize> {
    let b0 = bytes[i];
    let (len, lo, hi) = if b0 >= 0xC2 && b0 <= 0xDF {
        (2, 0x80, 0xBF)
    } else if b0 == 0xE0 {
        (3, 0xA0, 0xBF)
    } else if (b0 >= 0xE1 && b0 <= 0xEC) || b0 == 0xEE || b0 == 0xEF {
        (3, 0x80, 0xBF)
    } else if b0 == 0xED {
        (3, 0x80, 0x9F)
    } else if b0 == 0xF0 {
        (4, 0x90, 0xBF)
    } else if b0 >= 0xF1 && b0 <= 0xF3 {
        (4, 0x80, 0xBF)
    } else if b0 == 0xF4 {
        (4, 0x80, 0x8F)
    } else {
        return None;
    };
    if i + len > bytes.len() {
        return None;
    }
    let b1 = bytes[i + 1];
    if b1 < lo || b1 > hi {
        return None;
    }
    let mut k = 2;
    while k < len {
        let b = bytes[i + k];
        if b < 0x80 || b > 0xBF {
            return None;
        }
        k += 1;
    }
    Some(len)
}
