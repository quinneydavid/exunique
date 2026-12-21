//! `mkreq` escape language <-> exact bytes.
//!
//! Supported escapes: `\r`, `\n`, `\t`, `\0`, `\\`, `\xHH` (two hex digits).
//! Any other backslash sequence is an error. All other characters are copied as UTF-8 bytes.

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Escapes exact octets into an `mkreq` escape string (inverse of `unescape`).
pub fn escape(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b'\r' => out.push_str("\\r"),
            b'\n' => out.push_str("\\n"),
            b'\t' => out.push_str("\\t"),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7E => out.push(b as char),
            _ => {
                out.push_str("\\x");
                out.push(HEX_UPPER[(b >> 4) as usize] as char);
                out.push(HEX_UPPER[(b & 0x0F) as usize] as char);
            }
        }
    }
    out
}

/// Unescapes an `mkreq` string into exact octets.
pub fn unescape(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b != b'\\' {
            out.push(b);
            i += 1;
            continue;
        }
        if i + 1 >= bytes.len() {
            return Err(format!("trailing backslash at byte offset {}", i));
        }
        let next = bytes[i + 1];
        match next {
            b'r' => {
                out.push(b'\r');
                i += 2;
            }
            b'n' => {
                out.push(b'\n');
                i += 2;
            }
            b't' => {
                out.push(b'\t');
                i += 2;
            }
            b'0' => {
                out.push(0);
                i += 2;
            }
            b'\\' => {
                out.push(b'\\');
                i += 2;
            }
            b'x' => {
                if i + 3 >= bytes.len() {
                    return Err(format!("incomplete \\xHH escape at byte offset {}", i));
                }
                let hi = match hex_digit(bytes[i + 2]) {
                    Some(v) => v,
                    None => return Err(format!("invalid hex digit in \\xHH escape at byte offset {}", i)),
                };
                let lo = match hex_digit(bytes[i + 3]) {
                    Some(v) => v,
                    None => return Err(format!("invalid hex digit in \\xHH escape at byte offset {}", i)),
                };
                out.push((hi << 4) | lo);
                i += 4;
            }
            _ => {
                return Err(format!("unknown escape sequence '\\{}' at byte offset {}", next as char, i));
            }
        }
    }
    Ok(out)
}

fn hex_digit(b: u8) -> Option<u8> {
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
