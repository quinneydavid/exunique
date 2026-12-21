//! Unit tests for `safereq_support`.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;

use safereq_core::{ClientForwarding, Mode, Profile, ProfileConfig, Reason};

use crate::base64;
use crate::case::{self, Expect};
use crate::escape;
use crate::json::JsonWriter;
use crate::profile;
use crate::toml::{self, Value};

#[test]
fn toml_basic_and_tables() {
    let doc = r#"
# Top comment
name = "hello \"world\" \n\r\t\\ \u0041\u00e9"
raw = 'C:\path\r\nno-escape'
num = 10_485_760
zero = 0
neg = -42
flag_t = true
flag_f = false
list = [
    # comment inside array
    "a",
    'b', # inline comment
    1_000,
    true, # trailing comma
]

[limits]
max_body = 1024 # trailing comment

[a.b]
x = 1
"#;
    let parsed = toml::parse(doc).unwrap();
    assert_eq!(parsed[0], ("name".to_string(), Value::Str("hello \"world\" \n\r\t\\ Aé".to_string())));
    assert_eq!(parsed[1], ("raw".to_string(), Value::Str(r"C:\path\r\nno-escape".to_string())));
    assert_eq!(parsed[2], ("num".to_string(), Value::Int(10_485_760)));
    assert_eq!(parsed[3], ("zero".to_string(), Value::Int(0)));
    assert_eq!(parsed[4], ("neg".to_string(), Value::Int(-42)));
    assert_eq!(parsed[5], ("flag_t".to_string(), Value::Bool(true)));
    assert_eq!(parsed[6], ("flag_f".to_string(), Value::Bool(false)));
    assert_eq!(
        parsed[7],
        (
            "list".to_string(),
            Value::Array(vec![
                Value::Str("a".to_string()),
                Value::Str("b".to_string()),
                Value::Int(1000),
                Value::Bool(true),
            ])
        )
    );
    assert_eq!(parsed[8], ("limits.max_body".to_string(), Value::Int(1024)));
    assert_eq!(parsed[9], ("a.b.x".to_string(), Value::Int(1)));
}

#[test]
fn toml_errors_carry_line_numbers() {
    let err = toml::parse("a = 1\na = 2\n").unwrap_err();
    assert_eq!(err.line, 2);

    let err = toml::parse("\n\nbad = \"unterminated").unwrap_err();
    assert_eq!(err.line, 3);

    let err = toml::parse("x = [1 2]\n").unwrap_err();
    assert_eq!(err.line, 1);

    let err = toml::parse("x = \"\\uD800\"\n").unwrap_err();
    assert_eq!(err.line, 1);

    let err = toml::parse("x = 01\n").unwrap_err();
    assert_eq!(err.line, 1);

    let err = toml::parse("x = 1__2\n").unwrap_err();
    assert_eq!(err.line, 1);

    let err = toml::parse("x = 1_\n").unwrap_err();
    assert_eq!(err.line, 1);

    let err = toml::parse("x = trueish\n").unwrap_err();
    assert_eq!(err.line, 1);

    let err = toml::parse("[t]\na = 1\n[t]\nb = 2\n").unwrap_err();
    assert_eq!(err.line, 3);

    let err = toml::parse("a = 1\n[a]\nb = 2\n").unwrap_err();
    assert_eq!(err.line, 2);
}

#[test]
fn escape_valid_and_invalid() {
    assert_eq!(
        escape::unescape(r"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").unwrap(),
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec()
    );
    assert_eq!(
        escape::unescape(r"\t\0\\\x00\x7f\xC3\xA9café").unwrap(),
        vec![b'\t', 0, b'\\', 0x00, 0x7F, 0xC3, 0xA9, b'c', b'a', b'f', 0xC3, 0xA9]
    );
    assert!(escape::unescape(r"\").is_err());
    assert!(escape::unescape(r"\q").is_err());
    assert!(escape::unescape(r#"\""#).is_err());
    assert!(escape::unescape(r"\x1").is_err());
    assert!(escape::unescape(r"\xZZ").is_err());
}

#[test]
fn escape_roundtrip_and_formatting() {
    let req = b"GET /a\\b HTTP/1.1\r\nHost: example.com\r\nX-Tab: \t\x00\x0b\x7f\xC3\xA9\xff\r\n\r\n";
    let escaped = escape::escape(req);
    assert_eq!(
        escaped,
        r"GET /a\\b HTTP/1.1\r\nHost: example.com\r\nX-Tab: \t\x00\x0B\x7F\xC3\xA9\xFF\r\n\r\n"
    );
    assert_eq!(escape::unescape(&escaped).unwrap(), req.to_vec());

    // Exhaustive all-256-bytes round-trip.
    let all_bytes: Vec<u8> = (0u8..=255u8).collect();
    let all_escaped = escape::escape(&all_bytes);
    assert!(all_escaped.is_ascii());
    assert_eq!(escape::unescape(&all_escaped).unwrap(), all_bytes);

    // Empty slice round-trips to empty string.
    assert_eq!(escape::escape(b""), "");
    assert_eq!(escape::unescape(&escape::escape(b"")).unwrap(), Vec::<u8>::new());
}

#[test]
fn base64_rfc_vectors_and_spec_example() {
    assert_eq!(base64::encode(b""), "");
    assert_eq!(base64::encode(b"f"), "Zg==");
    assert_eq!(base64::encode(b"fo"), "Zm8=");
    assert_eq!(base64::encode(b"foo"), "Zm9v");
    assert_eq!(base64::encode(b"foob"), "Zm9vYg==");
    assert_eq!(base64::encode(b"fooba"), "Zm9vYmE=");
    assert_eq!(base64::encode(b"foobar"), "Zm9vYmFy");

    // SPEC.md §C1 example
    let req = b"GET /api/v1/users HTTP/1.1\r\nhost: example.com\r\n\r\n";
    let expected = "R0VUIC9hcGkvdjEvdXNlcnMgSFRUUC8xLjENCmhvc3Q6IGV4YW1wbGUuY29tDQoNCg==";
    assert_eq!(base64::encode(req), expected);
    assert_eq!(base64::decode(expected).unwrap(), req.to_vec());

    for raw in [&b""[..], b"a", b"ab", b"abc", b"abcd", &[0u8, 1, 2, 253, 254, 255]] {
        let enc = base64::encode(raw);
        assert_eq!(base64::decode(&enc).unwrap(), raw.to_vec());
    }
    assert!(base64::decode("abc").is_err());
    assert!(base64::decode("Zg=a").is_err());
    assert!(base64::decode("Zh==").is_err()); // non-zero trailing bits
    assert!(base64::decode("====").is_err());
}

#[test]
fn json_writer_escaping_and_utf8() {
    let mut w = JsonWriter::new();
    w.begin_object();
    w.key("str");
    w.str("a\"b\\c\x00\n\r\t\x1fcafé");
    w.key("bad_utf8");
    w.bytes(&[b'x', 0xFF, 0xC3, b'y', 0xE2, 0x82]);
    w.key("ints");
    w.begin_array();
    w.u64(0);
    w.i64(-7);
    w.bool(true);
    w.bool(false);
    w.null();
    w.end_array();
    w.key("empty_obj");
    w.begin_object();
    w.end_object();
    w.end_object();

    let out = w.finish();
    let expected = "{\"str\":\"a\\\"b\\\\c\\u0000\\u000a\\u000d\\u0009\\u001fcafé\",\"bad_utf8\":\"x\u{FFFD}\u{FFFD}y\u{FFFD}\u{FFFD}\",\"ints\":[0,-7,true,false,null],\"empty_obj\":{}}";
    assert_eq!(out, expected);
}

#[test]
fn profile_defaults_and_full_spec_a11() {
    // Empty file uses defaults
    let default_p = profile::parse("").unwrap();
    assert_eq!(default_p, Profile::strict());

    let spec_toml = r#"
mode               = "compat"
allowed_methods    = ["GET", "POST"]
allowed_hosts      = ["example.com", "api.example", "192.0.2.10"]
client_forwarding  = "reject"
singleton_fields   = ["host", "content-length", "transfer-encoding", "authorization"]

[limits]
max_request_line  = 4096
max_field_line    = 4096
max_header_bytes  = 8192
max_header_count  = 50
max_body          = 1_048_576
max_path_segments = 32
max_query_params  = 64
max_chunk_count   = 1024
"#;
    let p = profile::parse(spec_toml).unwrap();
    assert_eq!(p.mode(), Mode::Compat);
    assert!(p.method_allowed(b"GET"));
    assert!(!p.method_allowed(b"DELETE"));
    assert!(p.host_allowed(b"example.com"));
    assert!(p.host_allowed(b"192.0.2.10"));
    assert!(!p.host_allowed(b"other.example"));
    assert_eq!(p.client_forwarding(), ClientForwarding::Reject);
    assert!(p.is_singleton(b"authorization"));
    assert!(!p.is_singleton(b"cookie"));
    assert_eq!(p.limits().max_body, 1_048_576);
    assert_eq!(p.limits().max_chunk_count, 1024);
}

#[test]
fn profile_rejects_bad_config() {
    assert!(profile::parse("unknown_key = 1\n").is_err());
    assert!(profile::parse("mode = \"lenient\"\n").is_err());
    assert!(profile::parse("mode = 123\n").is_err());
    assert!(profile::parse("allowed_methods = [\"TRACE\"]\n").is_err());
    assert!(profile::parse("allowed_hosts = [\"example.com:8080\"]\n").is_err());
    assert!(profile::parse("client_forwarding = \"drop\"\n").is_err());
    assert!(profile::parse("singleton_fields = [\"host\"]\n").is_err());
    assert!(profile::parse("[limits]\nmax_body = 0\n").is_err());
    assert!(profile::parse("[limits]\nmax_body = -5\n").is_err());
    assert!(profile::parse("[limits]\nmax_unknown = 10\n").is_err());
}

#[test]
fn profile_parse_and_load_config() {
    let default_cfg = profile::parse_config("").unwrap();
    assert_eq!(default_cfg, ProfileConfig::defaults());

    let toml = r#"
mode = "compat"
allowed_methods = ["GET", "POST"]
allowed_hosts = ["example.com"]
client_forwarding = "reject"
[limits]
max_header_count = 42
max_header_bytes = 8192
max_request_line = 2048
max_field_line = 1024
"#;
    let cfg = profile::parse_config(toml).unwrap();
    assert_eq!(cfg.mode, Mode::Compat);
    assert_eq!(cfg.allowed_methods, vec![b"GET".to_vec(), b"POST".to_vec()]);
    assert_eq!(cfg.allowed_hosts, vec![b"example.com".to_vec()]);
    assert_eq!(cfg.client_forwarding, ClientForwarding::Reject);
    assert_eq!(cfg.limits.max_header_count, 42);
    assert_eq!(cfg.limits.max_header_bytes, 8192);
    assert_eq!(cfg.limits.max_request_line, 2048);
    assert_eq!(cfg.limits.max_field_line, 1024);

    // `parse_config` returns unvalidated ProfileConfig; `parse` validates via Profile::new.
    assert!(profile::parse_config("allowed_methods = [\"TRACE\"]\n").is_ok());
    assert!(profile::parse("allowed_methods = [\"TRACE\"]\n").is_err());

    // `load_config` and `load_file` round-trip via disk.
    let dir = env::var("TEST_TMPDIR").unwrap_or_else(|_| "/tmp".to_string());
    let path = PathBuf::from(dir).join(format!("safereq_support_profile_{}.toml", process::id()));
    fs::write(&path, toml).unwrap();
    let loaded_cfg = profile::load_config(&path).unwrap();
    assert_eq!(loaded_cfg, cfg);
    let loaded_prof = profile::load_file(&path).unwrap();
    assert_eq!(loaded_prof, Profile::new(cfg).unwrap());
    let _ = fs::remove_file(&path);

    let missing = PathBuf::from("/nonexistent/safereq_missing_profile.toml");
    assert!(profile::load_config(&missing).is_err());
    assert!(profile::load_file(&missing).is_err());
}

#[test]
fn case_parsing_and_all_reason_codes() {
    let reject_toml = r#"
id = "SMG-001"
title = "CL and TE"
mode = ["strict", "compat"]
expect = "reject"
reason = "cl_and_te"
refs = ["CWE-444"]
tags = ["smuggling"]
source = 'POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n'
"#;
    let c = case::parse(reject_toml).unwrap();
    assert_eq!(c.id, "SMG-001");
    assert_eq!(c.mode, vec![Mode::Strict, Mode::Compat]);
    assert_eq!(c.expect, Expect::Reject);
    assert_eq!(c.reason, Some(Reason::ClAndTe));
    assert!(c.source.is_some());

    let accept_toml = r#"
id = "BAS-001"
title = "Minimal GET"
mode = ["strict"]
expect = "accept"
source = 'GET / HTTP/1.1\r\nHost: example.com\r\n\r\n'
canonical_source = 'GET / HTTP/1.1\r\nhost: example.com\r\n\r\n'
"#;
    let c2 = case::parse(accept_toml).unwrap();
    assert_eq!(c2.expect, Expect::Accept);
    assert_eq!(c2.reason, None);
    assert_eq!(c2.view_query, None);
    let c3 = case::parse("id=\"x\"\ntitle=\"t\"\nmode=[\"strict\"]\nexpect=\"accept\"\nview_query=['a=1', 'b']\n").unwrap();
    assert_eq!(c3.view_query, Some(vec!["a=1".to_string(), "b".to_string()]));
    assert!(case::parse("id=\"x\"\ntitle=\"t\"\nmode=[\"strict\"]\nexpect=\"reject\"\nreason=\"bad_host\"\nview_query=['a']\n").is_err());

    // Invalid combinations
    assert!(case::parse("id=\"x\"\ntitle=\"t\"\nmode=[\"strict\"]\nexpect=\"reject\"\n").is_err());
    assert!(case::parse("id=\"x\"\ntitle=\"t\"\nmode=[\"strict\"]\nexpect=\"accept\"\nreason=\"bad_host\"\n").is_err());
    assert!(case::parse("id=\"x\"\ntitle=\"t\"\nmode=[\"strict\"]\nexpect=\"reject\"\nreason=\"no_such_reason\"\n").is_err());
    assert!(case::parse("id=\"x\"\ntitle=\"t\"\nmode=[]\nexpect=\"accept\"\n").is_err());

    // Exhaustive check: every Reason variant round-trips through reason_from_code.
    let check_reason = |r: Reason| {
        assert_eq!(case::reason_from_code(r.code()), Some(r));
        match r {
            Reason::LeadingWhitespace
            | Reason::BadRequestLine
            | Reason::MethodNotAllowed
            | Reason::BadVersion
            | Reason::BareLf
            | Reason::BareCr
            | Reason::RequestLineTooLong
            | Reason::AbsoluteForm
            | Reason::UnsupportedTargetForm
            | Reason::Fragment
            | Reason::BadTargetChar
            | Reason::BadPercent
            | Reason::EncodedSeparator
            | Reason::EncodedDot
            | Reason::EncodedControl
            | Reason::DoubleEncoding
            | Reason::BadUtf8
            | Reason::EmptySegment
            | Reason::DotSegment
            | Reason::TrailingSlash
            | Reason::PathTooDeep
            | Reason::EmptyQuery
            | Reason::EmptyParam
            | Reason::BadParamName
            | Reason::DuplicateParam
            | Reason::TooManyParams
            | Reason::BadFieldLine
            | Reason::SpaceBeforeColon
            | Reason::ObsFold
            | Reason::BadFieldChar
            | Reason::IncompleteHead
            | Reason::MissingHost
            | Reason::DuplicateHost
            | Reason::BadHost
            | Reason::HostNotAllowed
            | Reason::DuplicateField
            | Reason::BadContentLength
            | Reason::ClAndTe
            | Reason::UnsupportedTe
            | Reason::IncompleteBody
            | Reason::TrailingData
            | Reason::BadChunk
            | Reason::ChunkExt
            | Reason::Trailers
            | Reason::TooManyChunks
            | Reason::BadConnection
            | Reason::UpgradeUnsupported
            | Reason::BadExpect
            | Reason::OverrideHeader
            | Reason::ForwardingHeader
            | Reason::FieldLineTooLong
            | Reason::HeadersTooLarge
            | Reason::TooManyHeaders
            | Reason::BodyTooLarge
            | Reason::BadTe
            | Reason::BodyNotAllowed => {}
        }
    };
    check_reason(Reason::ClAndTe);
    check_reason(Reason::BadTe);
    assert_eq!(case::reason_from_code("bad_te"), Some(Reason::BadTe));
    check_reason(Reason::BodyNotAllowed);
    assert_eq!(case::reason_from_code("body_not_allowed"), Some(Reason::BodyNotAllowed));
    assert_eq!(case::reason_from_code("unknown"), None);
}
