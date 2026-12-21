//! A TOML-subset parser for `safereq.toml` and `case.toml`.
//!
//! Supports `#` comments, blank lines, `[table]` headers (including dotted names),
//! `key = value` assignments with bare keys `[A-Za-z0-9_-]+`, basic strings `"..."`
//! (`\" \\ \n \r \t \uXXXX`), literal strings `'...'`, integers (with optional `_`),
//! booleans, and (possibly multiline) arrays with optional trailing commas and comments.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Str(String),
    Int(i64),
    Bool(bool),
    Array(Vec<Value>),
}

impl Value {
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Str(_) => "string",
            Value::Int(_) => "integer",
            Value::Bool(_) => "boolean",
            Value::Array(_) => "array",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TomlError {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for TomlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

/// Parses TOML text into an ordered list of `(full_dotted_key, Value)`.
pub fn parse(input: &str) -> Result<Vec<(String, Value)>, TomlError> {
    let mut p = Parser { src: input, bytes: input.as_bytes(), pos: 0, line: 1 };
    p.parse_doc()
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
}

impl<'a> Parser<'a> {
    fn err<T>(&self, msg: impl Into<String>) -> Result<T, TomlError> {
        Err(TomlError { line: self.line, message: msg.into() })
    }

    fn err_at<T>(&self, line: usize, msg: impl Into<String>) -> Result<T, TomlError> {
        Err(TomlError { line, message: msg.into() })
    }

    fn peek(&self) -> Option<u8> {
        if self.pos < self.bytes.len() { Some(self.bytes[self.pos]) } else { None }
    }

    fn bump(&mut self) -> Option<u8> {
        if self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'\n' {
                self.line += 1;
            }
            Some(b)
        } else {
            None
        }
    }

    fn skip_hws(&mut self) {
        while let Some(b) = self.peek() {
            if b == b' ' || b == b'\t' {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn skip_comment(&mut self) {
        while let Some(b) = self.peek() {
            if b == b'\n' {
                break;
            }
            self.pos += 1;
        }
    }

    fn skip_blank_and_comments(&mut self) {
        loop {
            match self.peek() {
                Some(b' ' | b'\t' | b'\r') => {
                    self.pos += 1;
                }
                Some(b'\n') => {
                    self.pos += 1;
                    self.line += 1;
                }
                Some(b'#') => self.skip_comment(),
                _ => break,
            }
        }
    }

    fn expect_line_end(&mut self) -> Result<(), TomlError> {
        self.skip_hws();
        if self.peek() == Some(b'#') {
            self.skip_comment();
        }
        match self.peek() {
            None => Ok(()),
            Some(b'\n') => {
                self.bump();
                Ok(())
            }
            Some(b'\r') => {
                self.pos += 1;
                if self.peek() == Some(b'\n') {
                    self.bump();
                    Ok(())
                } else {
                    self.err("bare carriage return")
                }
            }
            Some(_) => self.err("unexpected trailing characters on line"),
        }
    }

    fn parse_doc(&mut self) -> Result<Vec<(String, Value)>, TomlError> {
        let mut entries: Vec<(String, Value)> = Vec::new();
        let mut seen_tables: Vec<String> = Vec::new();
        let mut current_table: Option<String> = None;

        loop {
            self.skip_blank_and_comments();
            let Some(b) = self.peek() else {
                return Ok(entries);
            };
            if b == b'[' {
                let header_line = self.line;
                self.pos += 1;
                self.skip_hws();
                let name = self.parse_dotted_key()?;
                self.skip_hws();
                if self.peek() != Some(b']') {
                    return self.err("expected ']' to close table header");
                }
                self.pos += 1;
                self.expect_line_end()?;
                if seen_tables.iter().any(|t: &String| t.as_str() == name.as_str()) {
                    return self.err_at(header_line, format!("duplicate table '[{}]'", name));
                }
                if entries.iter().any(|(k, _): &(String, Value)| k.as_str() == name.as_str()) {
                    return self.err_at(header_line, format!("table '[{}]' conflicts with key", name));
                }
                seen_tables.push(name.clone());
                current_table = Some(name);
            } else {
                let key_line = self.line;
                let key = self.parse_dotted_key()?;
                self.skip_hws();
                if self.peek() != Some(b'=') {
                    return self.err("expected '=' after key");
                }
                self.pos += 1;
                self.skip_hws();
                let value = self.parse_value(0)?;
                self.expect_line_end()?;

                let full_key = match &current_table {
                    Some(t) => format!("{}.{}", t, key),
                    None => key,
                };
                if entries.iter().any(|(k, _): &(String, Value)| k.as_str() == full_key.as_str()) {
                    return self.err_at(key_line, format!("duplicate key '{}'", full_key));
                }
                if has_prefix_conflict(&entries, &full_key) {
                    return self.err_at(key_line, format!("key '{}' conflicts with existing key", full_key));
                }
                entries.push((full_key, value));
            }
        }
    }

    fn parse_bare_key(&mut self) -> Result<String, TomlError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if is_bare_key_char(b) {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return self.err("expected bare key");
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn parse_dotted_key(&mut self) -> Result<String, TomlError> {
        let mut out = self.parse_bare_key()?;
        loop {
            self.skip_hws();
            if self.peek() == Some(b'.') {
                self.pos += 1;
                self.skip_hws();
                let part = self.parse_bare_key()?;
                out.push('.');
                out.push_str(&part);
            } else {
                break;
            }
        }
        Ok(out)
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, TomlError> {
        if depth > 16 {
            return self.err("array nesting too deep");
        }
        match self.peek() {
            Some(b'"') => self.parse_basic_string().map(Value::Str),
            Some(b'\'') => self.parse_literal_string().map(Value::Str),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b't' | b'f') => self.parse_bool().map(Value::Bool),
            Some(b'0'..=b'9' | b'+' | b'-') => self.parse_int().map(Value::Int),
            Some(_) => self.err("unexpected token where value was expected"),
            None => self.err("unexpected end of input where value was expected"),
        }
    }

    fn parse_basic_string(&mut self) -> Result<String, TomlError> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        loop {
            let Some(b) = self.peek() else {
                return self.err("unterminated basic string");
            };
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\n' || b == b'\r' {
                return self.err("unterminated basic string (newline before closing quote)");
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(esc) = self.bump() else {
                    return self.err("unterminated escape sequence in basic string");
                };
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let ch = self.parse_unicode_escape()?;
                        out.push(ch);
                    }
                    _ => return self.err(format!("unsupported escape sequence '\\{}'", esc as char)),
                }
                continue;
            }
            if (b < 0x20 && b != b'\t') || b == 0x7F {
                return self.err("control character in basic string");
            }
            let ch = self.src[self.pos..].chars().next().unwrap();
            out.push(ch);
            self.pos += ch.len_utf8();
        }
    }

    fn parse_unicode_escape(&mut self) -> Result<char, TomlError> {
        let mut code: u32 = 0;
        let mut i = 0;
        while i < 4 {
            let Some(b) = self.peek() else {
                return self.err("incomplete \\uXXXX escape");
            };
            let Some(d) = hex_val(b) else {
                return self.err("invalid hex digit in \\uXXXX escape");
            };
            self.pos += 1;
            code = (code << 4) | (d as u32);
            i += 1;
        }
        match char::from_u32(code) {
            Some(ch) => Ok(ch),
            None => self.err(format!("invalid unicode scalar U+{:04X}", code)),
        }
    }

    fn parse_literal_string(&mut self) -> Result<String, TomlError> {
        self.pos += 1; // opening '\''
        let mut out = String::new();
        loop {
            let Some(b) = self.peek() else {
                return self.err("unterminated literal string");
            };
            if b == b'\'' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\n' || b == b'\r' {
                return self.err("unterminated literal string (newline before closing quote)");
            }
            if (b < 0x20 && b != b'\t') || b == 0x7F {
                return self.err("control character in literal string");
            }
            let ch = self.src[self.pos..].chars().next().unwrap();
            out.push(ch);
            self.pos += ch.len_utf8();
        }
    }

    fn parse_bool(&mut self) -> Result<bool, TomlError> {
        let rest = &self.src[self.pos..];
        let (val, len) = if rest.starts_with("true") {
            (true, 4)
        } else if rest.starts_with("false") {
            (false, 5)
        } else {
            return self.err("invalid boolean value");
        };
        let after = self.pos + len;
        if after < self.bytes.len() && !is_value_delim(self.bytes[after]) {
            return self.err("invalid boolean value");
        }
        self.pos = after;
        Ok(val)
    }

    fn parse_int(&mut self) -> Result<i64, TomlError> {
        let mut neg = false;
        if let Some(b) = self.peek() {
            if b == b'-' {
                neg = true;
                self.pos += 1;
            } else if b == b'+' {
                self.pos += 1;
            }
        }
        let first = match self.peek() {
            Some(b) if b.is_ascii_digit() => b,
            _ => return self.err("invalid integer"),
        };
        if first == b'0' {
            self.pos += 1;
            if let Some(next) = self.peek() {
                if !is_value_delim(next) {
                    return self.err("leading zeros are not allowed in integers");
                }
            }
            return Ok(0);
        }
        let mut acc: i64 = 0;
        let mut prev_underscore = false;
        while let Some(b) = self.peek() {
            if b == b'_' {
                if prev_underscore {
                    return self.err("consecutive underscores in integer");
                }
                prev_underscore = true;
                self.pos += 1;
            } else if b.is_ascii_digit() {
                prev_underscore = false;
                self.pos += 1;
                let d = (b - b'0') as i64;
                acc = match acc.checked_mul(10) {
                    Some(v) => v,
                    None => return self.err("integer overflow"),
                };
                acc = if neg {
                    match acc.checked_sub(d) {
                        Some(v) => v,
                        None => return self.err("integer overflow"),
                    }
                } else {
                    match acc.checked_add(d) {
                        Some(v) => v,
                        None => return self.err("integer overflow"),
                    }
                };
            } else if is_value_delim(b) {
                break;
            } else {
                return self.err("invalid character in integer");
            }
        }
        if prev_underscore {
            return self.err("trailing underscore in integer");
        }
        Ok(acc)
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, TomlError> {
        self.pos += 1; // opening '['
        let mut items: Vec<Value> = Vec::new();
        loop {
            self.skip_blank_and_comments();
            match self.peek() {
                None => return self.err("unterminated array"),
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                Some(_) => {}
            }
            let item = self.parse_value(depth)?;
            items.push(item);
            self.skip_blank_and_comments();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                None => return self.err("unterminated array"),
                Some(_) => return self.err("expected ',' or ']' in array"),
            }
        }
    }
}

fn is_bare_key_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_value_delim(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b',' | b']' | b'#')
}

fn hex_val(b: u8) -> Option<u8> {
    if b.is_ascii_digit() {
        Some(b - b'0')
    } else if b >= b'a' && b <= b'f' {
        Some(b - b'a' + 10)
    } else if b >= b'A' && b <= b'F' {
        Some(b - b'A' + 10)
    } else {
        None
    }
}

fn has_prefix_conflict(entries: &[(String, Value)], key: &str) -> bool {
    for (existing, _) in entries {
        if key.len() > existing.len()
            && key.starts_with(existing.as_str())
            && key.as_bytes()[existing.len()] == b'.'
        {
            return true;
        }
        if existing.len() > key.len()
            && existing.starts_with(key)
            && existing.as_bytes()[key.len()] == b'.'
        {
            return true;
        }
    }
    false
}
