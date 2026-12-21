//! Loading a `safereq_core::Profile` from `safereq.toml` (SPEC.md §A11).

use std::fs;
use std::path::Path;

use safereq_core::{ClientForwarding, Mode, Profile, ProfileConfig, ProfileError};

use crate::toml::{self, Value};

/// Parses `"strict"` or `"compat"`.
pub fn parse_mode(s: &str) -> Result<Mode, String> {
    match s {
        "strict" => Ok(Mode::Strict),
        "compat" => Ok(Mode::Compat),
        _ => Err(format!("invalid mode '{}': expected \"strict\" or \"compat\"", s)),
    }
}

/// Loads a `Profile` from a `safereq.toml` file on disk.
pub fn load_file(path: &Path) -> Result<Profile, String> {
    let cfg = load_config(path)?;
    Profile::new(cfg)
        .map_err(|e| format!("in profile '{}': {}", path.display(), format_profile_error(e)))
}

/// Loads an unvalidated `ProfileConfig` from a `safereq.toml` file on disk.
pub fn load_config(path: &Path) -> Result<ProfileConfig, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed to read profile '{}': {}", path.display(), e))?;
    parse_config(&text).map_err(|e| format!("in profile '{}': {}", path.display(), e))
}

/// Parses `safereq.toml` text into a validated `Profile`.
pub fn parse(text: &str) -> Result<Profile, String> {
    let cfg = parse_config(text)?;
    Profile::new(cfg).map_err(format_profile_error)
}

/// Parses `safereq.toml` text into a `ProfileConfig`.
pub fn parse_config(text: &str) -> Result<ProfileConfig, String> {
    let entries = toml::parse(text).map_err(|e| format!("TOML error: {}", e))?;
    let mut cfg = ProfileConfig::defaults();

    for (key, value) in entries {
        match key.as_str() {
            "mode" => {
                let s = expect_str(&key, &value)?;
                cfg.mode = parse_mode(s)?;
            }
            "allowed_methods" => {
                cfg.allowed_methods = expect_byte_list(&key, &value)?;
            }
            "allowed_hosts" => {
                cfg.allowed_hosts = expect_byte_list(&key, &value)?;
            }
            "client_forwarding" => {
                let s = expect_str(&key, &value)?;
                cfg.client_forwarding = match s {
                    "strip" => ClientForwarding::Strip,
                    "reject" => ClientForwarding::Reject,
                    "preserve" => ClientForwarding::Preserve,
                    _ => {
                        return Err(format!(
                            "invalid client_forwarding '{}': expected \"strip\", \"reject\", or \"preserve\"",
                            s
                        ));
                    }
                };
            }
            "singleton_fields" => {
                cfg.singleton_fields = expect_byte_list(&key, &value)?;
            }
            "limits.max_request_line" => {
                cfg.limits.max_request_line = expect_usize(&key, &value)?;
            }
            "limits.max_field_line" => {
                cfg.limits.max_field_line = expect_usize(&key, &value)?;
            }
            "limits.max_header_bytes" => {
                cfg.limits.max_header_bytes = expect_usize(&key, &value)?;
            }
            "limits.max_header_count" => {
                cfg.limits.max_header_count = expect_usize(&key, &value)?;
            }
            "limits.max_body" => {
                cfg.limits.max_body = expect_u64(&key, &value)?;
            }
            "limits.max_path_segments" => {
                cfg.limits.max_path_segments = expect_usize(&key, &value)?;
            }
            "limits.max_query_params" => {
                cfg.limits.max_query_params = expect_usize(&key, &value)?;
            }
            "limits.max_chunk_count" => {
                cfg.limits.max_chunk_count = expect_usize(&key, &value)?;
            }
            _ => {
                return Err(format!("unknown profile key '{}'", key));
            }
        }
    }

    Ok(cfg)
}

fn expect_str<'a>(key: &str, value: &'a Value) -> Result<&'a str, String> {
    match value {
        Value::Str(s) => Ok(s.as_str()),
        other => Err(format!("key '{}' expects a string, got {}", key, other.type_name())),
    }
}

fn expect_byte_list(key: &str, value: &Value) -> Result<Vec<Vec<u8>>, String> {
    let items = match value {
        Value::Array(arr) => arr,
        other => return Err(format!("key '{}' expects an array of strings, got {}", key, other.type_name())),
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        match item {
            Value::Str(s) => out.push(s.as_bytes().to_vec()),
            other => {
                return Err(format!(
                    "key '{}' expects an array of strings, got element of type {}",
                    key,
                    other.type_name()
                ));
            }
        }
    }
    Ok(out)
}

fn expect_usize(key: &str, value: &Value) -> Result<usize, String> {
    let n = match value {
        Value::Int(n) => *n,
        other => return Err(format!("key '{}' expects an integer, got {}", key, other.type_name())),
    };
    if n < 0 {
        return Err(format!("key '{}' must be non-negative, got {}", key, n));
    }
    usize::try_from(n).map_err(|_| format!("key '{}' value {} out of range", key, n))
}

fn expect_u64(key: &str, value: &Value) -> Result<u64, String> {
    let n = match value {
        Value::Int(n) => *n,
        other => return Err(format!("key '{}' expects an integer, got {}", key, other.type_name())),
    };
    if n < 0 {
        return Err(format!("key '{}' must be non-negative, got {}", key, n));
    }
    Ok(n as u64)
}

/// Formats a `ProfileError` as a human-readable diagnostic message.
pub fn format_profile_error(err: ProfileError) -> String {
    match err {
        ProfileError::BadMethod(m) => {
            format!("invalid method in allowed_methods: '{}'", String::from_utf8_lossy(&m))
        }
        ProfileError::BadHost(h) => {
            format!("invalid host in allowed_hosts: '{}'", String::from_utf8_lossy(&h))
        }
        ProfileError::BadFieldName(f) => {
            format!("invalid field name in singleton_fields: '{}'", String::from_utf8_lossy(&f))
        }
        ProfileError::MissingSingleton(name) => {
            format!("singleton_fields must include '{}'", name)
        }
        ProfileError::ZeroLimit(name) => {
            format!("limit '{}' must be greater than zero", name)
        }
    }
}
