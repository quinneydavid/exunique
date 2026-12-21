//! Standard Base64 (RFC 4648 §4) with `=` padding.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes `input` into standard Base64 with `=` padding.
pub fn encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        out.push(ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        out.push(ALPHABET[(n & 0x3F) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        out.push(ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        out.push('=');
    }
    out
}

/// Decodes standard Base64 with `=` padding.
pub fn decode(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 != 0 {
        return Err("base64 length must be a multiple of 4".to_string());
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i];
        let b1 = bytes[i + 1];
        let b2 = bytes[i + 2];
        let b3 = bytes[i + 3];
        let last = i + 4 == bytes.len();

        let v0 = decode_val(b0).ok_or_else(|| format!("invalid base64 byte at offset {}", i))?;
        let v1 = decode_val(b1).ok_or_else(|| format!("invalid base64 byte at offset {}", i + 1))?;

        if b2 == b'=' {
            if !last || b3 != b'=' {
                return Err(format!("invalid base64 padding at offset {}", i + 2));
            }
            if (v1 & 0x0F) != 0 {
                return Err("non-zero trailing bits in base64".to_string());
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if b3 == b'=' {
            if !last {
                return Err(format!("invalid base64 padding at offset {}", i + 3));
            }
            let v2 = decode_val(b2).ok_or_else(|| format!("invalid base64 byte at offset {}", i + 2))?;
            if (v2 & 0x03) != 0 {
                return Err("non-zero trailing bits in base64".to_string());
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        } else {
            let v2 = decode_val(b2).ok_or_else(|| format!("invalid base64 byte at offset {}", i + 2))?;
            let v3 = decode_val(b3).ok_or_else(|| format!("invalid base64 byte at offset {}", i + 3))?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
        i += 4;
    }
    Ok(out)
}

fn decode_val(b: u8) -> Option<u8> {
    if b >= b'A' && b <= b'Z' {
        Some(b - b'A')
    } else if b >= b'a' && b <= b'z' {
        Some(b - b'a' + 26)
    } else if b >= b'0' && b <= b'9' {
        Some(b - b'0' + 52)
    } else if b == b'+' {
        Some(62)
    } else if b == b'/' {
        Some(63)
    } else {
        None
    }
}
