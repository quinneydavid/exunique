//! Published vectors and end-to-end decisions on independently signed fixtures.
use crate::{decide, hmac_sha256, sha256, Decision, DenyReason, Policy, PolicyError, Requirement, Rule};
use crate::token::{verify, Verified, signature};
use safereq_core::{RequestView, serialize};

#[test]
fn sha256_examples() {
    assert_eq!(sha256(b"abc"),
        b"\xba\x78\x16\xbf\x8f\x01\xcf\xea\x41\x41\x40\xde\x5d\xae\x22\x23\xb0\x03\x61\xa3\x96\x17\x7a\x9c\xb4\x10\xff\x61\xf2\x00\x15\xad".to_vec());
    assert_eq!(sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        b"\x24\x8d\x6a\x61\xd2\x06\x38\xb8\xe5\xc0\x26\x93\x0c\x3e\x60\x39\xa3\x3c\xe4\x59\x64\xff\x21\x67\xf6\xec\xed\xd4\x19\xdb\x06\xc1".to_vec());
    assert_eq!(sha256(&vec![b'a'; 1_000_000]),
        b"\xcd\xc7\x6e\x5c\x99\x14\xfb\x92\x81\xa1\xc7\xe2\x84\xd7\x3e\x67\xf1\x80\x9a\x48\xa4\x97\x20\x0e\x04\x6d\x39\xcc\xc7\x11\x2c\xd0".to_vec());
}

#[test]
fn rfc4231() {
    // Case 1
    assert_eq!(hmac_sha256(&vec![0x0b; 20], b"Hi There"),
        b"\xb0\x34\x4c\x61\xd8\xdb\x38\x53\x5c\xa8\xaf\xce\xaf\x0b\xf1\x2b\x88\x1d\xc2\x00\xc9\x83\x3d\xa7\x26\xe9\x37\x6c\x2e\x32\xcf\xf7".to_vec());
    // Case 2
    assert_eq!(hmac_sha256(b"Jefe", b"what do ya want for nothing?"),
        b"\x5b\xdc\xc1\x46\xbf\x60\x75\x4e\x6a\x04\x24\x26\x08\x95\x75\xc7\x5a\x00\x3f\x08\x9d\x27\x39\x83\x9d\xec\x58\xb9\x64\xec\x38\x43".to_vec());
    // Case 3
    assert_eq!(hmac_sha256(&vec![0xaa; 20], &vec![0xdd; 50]),
        b"\x77\x3e\xa9\x1e\x36\x80\x0e\x46\x85\x4d\xb8\xeb\xd0\x91\x81\xa7\x29\x59\x09\x8b\x3e\xf8\xc1\x22\xd9\x63\x55\x14\xce\xd5\x65\xfe".to_vec());
    // Case 4
    assert_eq!(hmac_sha256(&b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19".to_vec(), &vec![0xcd; 50]),
        b"\x82\x55\x8a\x38\x9a\x44\x3c\x0e\xa4\xcc\x81\x98\x99\xf2\x08\x3a\x85\xf0\xfa\xa3\xe5\x78\xf8\x07\x7a\x2e\x3f\xf4\x67\x29\x66\x5b".to_vec());
    // Case 5
    assert_eq!(hmac_sha256(&vec![0x0c; 20], b"Test With Truncation")[..16].to_vec(),
        b"\xa3\xb6\x16\x74\x73\x10\x0e\xe0\x6e\x0c\x79\x6c\x29\x55\x55\x2b".to_vec());
    // Case 6
    assert_eq!(hmac_sha256(&vec![0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First"),
        b"\x60\xe4\x31\x59\x1e\xe0\xb6\x7f\x0d\x8a\x26\xaa\xcb\xf5\xb7\x7f\x8e\x0b\xc6\x21\x37\x28\xc5\x14\x05\x46\x04\x0f\x0e\xe3\x7f\x54".to_vec());
    // Case 7
    assert_eq!(hmac_sha256(&vec![0xaa; 131], b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."),
        b"\x9b\x09\xff\xa7\x1b\x94\x2f\xcb\x27\x63\x5f\xbc\xd5\xb0\xe9\x44\xbf\xdc\x63\x64\x4f\x07\x13\x93\x8a\x7f\x51\x53\x5c\x3a\x35\xe2".to_vec());
}

#[test]
fn signature_positions() {
    let tag = vec![0x83; 32];
    assert!(signature(&tag, &tag));
    assert!(!signature(&tag, &tag[..31]));
    for i in 0..32 {
        let mut other = tag.clone();
        other[i] = 0;
        assert!(!signature(&tag, &other));
    }
}

#[test]
fn rfc7515_a1() {
    let key = b"\x03\x23\x35\x4b\x2b\x0f\xa5\xbc\x83\x7e\x06\x65\x77\x7b\xa6\x8f\x5a\xb3\x28\xe6\xf0\x54\xc9\x28\xa9\x0f\x84\xb2\xd2\x50\x2e\xbf\xd3\xfb\x5a\x92\xd2\x06\x47\xef\x96\x8a\xb4\xc3\x77\x62\x3d\x22\x3d\x2e\x21\x72\x05\x2e\x4f\x08\xc0\xcd\x9a\xf5\x67\xd0\x80\xa3".to_vec();
    let token = b"eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    assert!(matches!(verify(&key, 1300819379, token), Verified::Claims(_)));
    assert!(matches!(verify(&key, 1300819380, token), Verified::Expired));
    // The RFC payload has no audience.
    let mut field = b"Bearer ".to_vec();
    field.extend_from_slice(token);
    let policy = Policy::new(vec![protected()], key).unwrap();
    deny(decide(&request(&field), &policy, 1300819379), 403, DenyReason::Forbidden);
}

fn protected() -> Rule {
    Rule {
        methods: vec![b"GET".to_vec(), b"POST".to_vec()],
        prefix: vec![b"admin".to_vec()],
        requirement: Requirement::Token {
            aud: b"api".to_vec(),
            roles: vec![b"read".to_vec(), b"write".to_vec()],
        },
    }
}

fn public() -> Rule {
    Rule {
        methods: vec![b"GET".to_vec()],
        prefix: Vec::new(),
        requirement: Requirement::Public,
    }
}

fn policy() -> Policy {
    Policy::new(vec![protected()], vec![42; 32]).unwrap()
}

fn request(value: &[u8]) -> RequestView {
    RequestView {
        method: b"GET".to_vec(), host: b"example.com".to_vec(),
        path: vec![b"admin".to_vec()], path_raw: b"/admin".to_vec(),
        query: Vec::new(), query_raw: None,
        fields: vec![(b"x".to_vec(), b"1".to_vec()),
                     (b"authorization".to_vec(), value.to_vec()),
                     (b"y".to_vec(), b"2".to_vec())],
        framed: false, body: Vec::new(),
    }
}

fn deny(d: Decision, status: u16, reason: DenyReason) {
    assert_eq!(d, Decision::Deny { status, reason });
}

fn forward(d: Decision) {
    match d {
        Decision::Forward { view } => {
            assert_eq!(serialize(&view), b"GET /admin HTTP/1.1\r\nhost: example.com\r\nx: 1\r\ny: 2\r\n\r\n".to_vec());
        }
        Decision::Deny { .. } => panic!("expected forward"),
    }
}

const GOOD: &[u8] = b"Bearer eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjEwMCwibmJmIjo1MCwiYXVkIjoiYXBpIiwicm9sZXMiOlsid3JpdGUiLCJyZWFkIl19.MPbjdWVTV-xbq3Qrlhrw0ZTq9YNQE6-u5CXgUly-n-Q";

#[test]
fn dates_and_permissions() {
    let p = policy();
    let v = request(GOOD);
    forward(decide(&v, &p, 99));
    forward(decide(&v, &p, 50));
    deny(decide(&v, &p, 49), 401, DenyReason::Expired);
    deny(decide(&v, &p, 100), 401, DenyReason::Expired);
    // Array aud, mixed-case typ, escaped name and surrogate pair in unknown claim.
    let v = request(b"bearer eyJhbGciOiJIUzI1NiIsInR5cCI6Imp3VCJ9.eyJleHAiOjEwMCwiXHUwMDYxdWQiOlsib3RoZXIiLCJhcGkiXSwicm9sZXMiOlsid3JpdGUiLCJyZWFkIl0sInUiOiJcdWQ4M2RcdWRlMDAifQ.6jG3G4FCvr8i7v-JQvr7YK9ZfizK17lddfvSD_V_ydM");
    forward(decide(&v, &p, 60));
    // Missing role
    let v = request(b"Bearer eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjEwMCwibmJmIjo1MCwiYXVkIjoiYXBpIiwicm9sZXMiOlsid3JpdGUiXX0.siSNE7E-HqiEE40zgsnpsujyyBtMWUtT2j5lBSe2g0A");
    deny(decide(&v, &p, 60), 403, DenyReason::Forbidden);
    // Wrong audience
    let v = request(b"Bearer eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjEwMCwibmJmIjo1MCwiYXVkIjoiZWxzZXdoZXJlIiwicm9sZXMiOlsid3JpdGUiLCJyZWFkIl19.efwGTnNSj7Iw5UGtIW5cRofsHYCaPJZEm01Huu_snsE");
    deny(decide(&v, &p, 60), 403, DenyReason::Forbidden);
    // Mixed roles
    let v = request(b"Bearer eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjEwMCwibmJmIjo1MCwiYXVkIjoiYXBpIiwicm9sZXMiOlsid3JpdGUiLCJyZWFkIiwwXX0.dkxZSbG1FzqM98SiT6zIZW6Zvq9MiFJr63ZyGXuvhNY");
    deny(decide(&v, &p, 60), 403, DenyReason::Forbidden);
    // Mixed audience
    let v = request(b"Bearer eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjEwMCwibmJmIjo1MCwiYXVkIjpbImFwaSIsZmFsc2VdLCJyb2xlcyI6WyJ3cml0ZSIsInJlYWQiXX0.PskP4p4Q9FX-tKvaX3gPevOTkcKSgKIYRqOJ8J0uDJ0");
    deny(decide(&v, &p, 60), 403, DenyReason::Forbidden);
}

#[test]
fn bad_tokens() {
    let p = policy();
    // Tampered signature
    let v = request(b"Bearer eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjEwMCwibmJmIjo1MCwiYXVkIjoiYXBpIiwicm9sZXMiOlsid3JpdGUiLCJyZWFkIl19.APbjdWVTV-xbq3Qrlhrw0ZTq9YNQE6-u5CXgUly-n-Q");
    deny(decide(&v, &p, 60), 401, DenyReason::BadToken);
    // Padding
    let v = request(b"Bearer eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjEwMCwibmJmIjo1MCwiYXVkIjoiYXBpIiwicm9sZXMiOlsid3JpdGUiLCJyZWFkIl19.MPbjdWVTV-xbq3Qrlhrw0ZTq9YNQE6-u5CXgUly-n-Q=");
    deny(decide(&v, &p, 60), 401, DenyReason::BadToken);
    // Nonzero unused bits, same decoded signature
    let v = request(b"Bearer eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjEwMCwibmJmIjo1MCwiYXVkIjoiYXBpIiwicm9sZXMiOlsid3JpdGUiLCJyZWFkIl19.MPbjdWVTV-xbq3Qrlhrw0ZTq9YNQE6-u5CXgUly-n-R");
    deny(decide(&v, &p, 60), 401, DenyReason::BadToken);
    // none
    let v = request(&[&b"Bearer eyJhbGciOiJub25lIn0"[..], &b".eyJleHAiOjEwMCwibmJmIjo1MCwiYXVkIjoiYXBpIiwicm9sZXMiOlsid3JpdGUiLCJyZWFkIl19.kARxLtlHC0Z6PFJTVe-lq_kwtxROfxvIuz6EALYZfRo"[..]].concat());
    deny(decide(&v, &p, 60), 401, DenyReason::BadToken);
    // HS384
    let v = request(b"Bearer eyJhbGciOiJIUzM4NCJ9.eyJleHAiOjEwMCwibmJmIjo1MCwiYXVkIjoiYXBpIiwicm9sZXMiOlsid3JpdGUiLCJyZWFkIl19.DhsJu11iwxqR9BQ_qOtjWY5BqQw004PNWdrsw2r1MRY");
    deny(decide(&v, &p, 60), 401, DenyReason::BadToken);
    // RS256
    let v = request(&[&b"Bearer eyJhbGciOiJSUzI1NiJ9"[..], &b".eyJleHAiOjEwMCwibmJmIjo1MCwiYXVkIjoiYXBpIiwicm9sZXMiOlsid3JpdGUiLCJyZWFkIl19.I9Tu_Yl4juo24TZtpqXZ5ySF3VKAIxMppBJ8oymKyHQ"[..]].concat());
    deny(decide(&v, &p, 60), 401, DenyReason::BadToken);
    // Unknown header member
    let v = request(b"Bearer eyJhbGciOiJIUzI1NiIsImtpZCI6ImJhZCJ9.eyJleHAiOjEwMCwibmJmIjo1MCwiYXVkIjoiYXBpIiwicm9sZXMiOlsid3JpdGUiLCJyZWFkIl19.CwJBeA33o8xgPZVa84ZL2rOQFY2l6bEFiY8yGBaDlJM");
    deny(decide(&v, &p, 60), 401, DenyReason::BadToken);
    // Wrong typ
    let v = request(b"Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6Im90aGVyIn0.eyJleHAiOjEwMCwibmJmIjo1MCwiYXVkIjoiYXBpIiwicm9sZXMiOlsid3JpdGUiLCJyZWFkIl19.0tOME9CVp6JAeJy46xbwrprYbZBSYz_OHRnJDHfxswk");
    deny(decide(&v, &p, 60), 401, DenyReason::BadToken);
    // Duplicate escaped claim
    let v = request(b"Bearer eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjEwMCwibmJmIjo1MCwiYXVkIjoiYXBpIiwicm9sZXMiOlsid3JpdGUiLCJyZWFkIl0sIlx1MDA2NXhwIjoxMDF9.eFCvVMdHnojrt0qOUyVI4Ctqr8avpltOaXbGqsj4rtY");
    deny(decide(&v, &p, 60), 401, DenyReason::BadToken);
    // Duplicate nested name
    let v = request(b"Bearer eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjEwMCwibmJmIjo1MCwiYXVkIjoiYXBpIiwicm9sZXMiOlsid3JpdGUiLCJyZWFkIl0sIngiOnsiYSI6MSwiYSI6Mn19.bWamw9LxlHl4rYJGaz_pqCIm3lA_GwXXMVokt75F5WE");
    deny(decide(&v, &p, 60), 401, DenyReason::BadToken);
    // Missing exp
    let v = request(b"Bearer eyJhbGciOiJIUzI1NiJ9.e30.NzPd--zkzcxEmM-0s8Wur1HNz5LnwMgQTkuM2uh-HKg");
    deny(decide(&v, &p, 60), 401, DenyReason::BadToken);
}

#[test]
fn numeric_dates() {
    let p = policy();
    // exp = 1.0
    let v = request(b"Bearer eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjEuMCwibmJmIjo1MCwiYXVkIjoiYXBpIiwicm9sZXMiOlsid3JpdGUiLCJyZWFkIl19.IUAQMmz_hBHCsT5uPvKJvb5amJqhw8B2NC2BBEja7N0");
    deny(decide(&v, &p, 60), 401, DenyReason::BadToken);
    // exp = 1e2
    let v = request(b"Bearer eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjFlMiwibmJmIjo1MCwiYXVkIjoiYXBpIiwicm9sZXMiOlsid3JpdGUiLCJyZWFkIl19.xTehzPhO8Mtn0bp8gxQi7JF2h0_KWPNwGBT7aAhrbYM");
    deny(decide(&v, &p, 60), 401, DenyReason::BadToken);
    // exp = -1
    let v = request(b"Bearer eyJhbGciOiJIUzI1NiJ9.eyJleHAiOi0xLCJuYmYiOjUwLCJhdWQiOiJhcGkiLCJyb2xlcyI6WyJ3cml0ZSIsInJlYWQiXX0.7sQ_QKuIjBFA4MKW_QIZw86OhjRiux3EdPrd_If2XmA");
    deny(decide(&v, &p, 60), 401, DenyReason::BadToken);
    // exp = 01
    let v = request(b"Bearer eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjAxLCJuYmYiOjUwLCJhdWQiOiJhcGkiLCJyb2xlcyI6WyJ3cml0ZSIsInJlYWQiXX0.0b5JbtmxDJfbRYUa-RdPWxF0bZ8sviIZdw7f1BpVQAc");
    deny(decide(&v, &p, 60), 401, DenyReason::BadToken);
    // exp = 18446744073709551616
    let v = request(b"Bearer eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjE4NDQ2NzQ0MDczNzA5NTUxNjE2LCJuYmYiOjUwLCJhdWQiOiJhcGkiLCJyb2xlcyI6WyJ3cml0ZSIsInJlYWQiXX0.GZSCNJtcPSbqVIaSEoIfvzPij-_u-vtAxUVHuUbbnVs");
    deny(decide(&v, &p, 60), 401, DenyReason::BadToken);
    // exp = "100"
    let v = request(b"Bearer eyJhbGciOiJIUzI1NiJ9.eyJleHAiOiIxMDAiLCJuYmYiOjUwLCJhdWQiOiJhcGkiLCJyb2xlcyI6WyJ3cml0ZSIsInJlYWQiXX0._KRE5RjP-ps0mQA-UPvB9HYMQW8Ea-adiuW_GtkyvWU");
    deny(decide(&v, &p, 60), 401, DenyReason::BadToken);
    // Maximum u64
    let v = request(b"Bearer eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjE4NDQ2NzQ0MDczNzA5NTUxNjE1LCJuYmYiOjUwLCJhdWQiOiJhcGkiLCJyb2xlcyI6WyJ3cml0ZSIsInJlYWQiXX0.-drGhjK2d4_JZvd-Tmm8AcRln4tE5OnaRjWVPNU7Q4A");
    forward(decide(&v, &p, 60));
}

#[test]
fn policy_and_routing() {
    assert!(matches!(Policy::new(Vec::new(), vec![0; 31]), Err(PolicyError::ShortKey)));
    let closed = Policy::new(Vec::new(), vec![0; 32]).unwrap();
    let mut v = request(GOOD);
    deny(decide(&v, &closed, 60), 403, DenyReason::NoRule);
    v.path = vec![b"administrator".to_vec()];
    v.path_raw = b"/administrator".to_vec();
    deny(decide(&v, &policy(), 60), 403, DenyReason::NoRule);
    v.path = vec![b"admin".to_vec(), b"logs".to_vec()];
    v.path_raw = b"/admin/logs".to_vec();
    v.method = b"POST".to_vec();
    assert!(matches!(decide(&v, &policy(), 60), Decision::Forward { .. }));
    v.method = b"PUT".to_vec();
    deny(decide(&v, &policy(), 60), 403, DenyReason::NoRule);

    let mut no_header = request(GOOD);
    no_header.fields.clear();
    let private_first = Policy::new(vec![protected(), public()], vec![42; 32]).unwrap();
    deny(decide(&no_header, &private_first, 60), 401, DenyReason::MissingToken);
    let public_first = Policy::new(vec![public(), protected()], vec![42; 32]).unwrap();
    forward(decide(&request(b"not a bearer token"), &public_first, 60));
}

#[test]
fn credentials_and_stripping() {
    let p = policy();
    let mut v = request(GOOD);
    v.fields.push((b"authorization".to_vec(), GOOD.to_vec()));
    deny(decide(&v, &p, 60), 401, DenyReason::BadToken);
    forward(decide(&v, &Policy::new(vec![public()], vec![42; 32]).unwrap(), 60));
    assert_eq!(v.fields.len(), 4);
    for scheme in [b"Basic ".as_slice(), b"Bearer  ", b"Bearer\t", b"Bearer"] {
        let mut wrong = scheme.to_vec();
        wrong.extend_from_slice(&GOOD[7..]);
        deny(decide(&request(&wrong), &p, 60), 401, DenyReason::BadToken);
    }
}

#[test]
fn strict_base64url() {
    use crate::codec::decode;
    assert_eq!(decode(b"_w"), Some(vec![255]));
    assert_eq!(decode(b"__8"), Some(vec![255, 255]));
    assert_eq!(decode(b"----"), Some(vec![251, 239, 190]));
    for part in [b"_".as_slice(), b"_x", b"__9", b"/w", b"+w", b"_w==", b"  "] {
        assert_eq!(decode(part), None);
    }
}

#[test]
fn json_grammar() {
    use crate::json::json;
    assert!(json(br#" [true,false,null, -0.2e+03, {"a":"\"\\\/\b\f\n\r\t"}] "#).is_some());
    assert!(json(b" \t\r\n[[],{},0,-9.2E-3]\r\n").is_some());
    for bad in [b"".as_slice(), b"[] []", b"[1,]", b"[1 2]", b"{\"x\":1,}", b"1e",
                b"01", b"1.", b"NaN", b"\"raw\n\"", b"\"\xc0\x80\"", br#""\uD800""#,
                br#""\uDC00""#, br#""\ud800\u0041""#, br#""\x20""#, br#"{"x":1,"\u0078":2}"#,
                b"{\"\xf0\x9f\x98\x80\":1,\"\\ud83d\\ude00\":2}"] {
        assert!(json(bad).is_none());
    }
    let mut nested = vec![b'['; 16];
    nested.extend_from_slice(&vec![b']'; 16]);
    assert!(json(&nested).is_some());
    let mut too_deep = vec![b'['];
    too_deep.extend_from_slice(&nested);
    too_deep.push(b']');
    assert!(json(&too_deep).is_none());
}

#[test]
fn reason_codes() {
    assert_eq!(DenyReason::NoRule.code(), "no_rule");
    assert_eq!(DenyReason::MissingToken.code(), "missing_token");
    assert_eq!(DenyReason::BadToken.code(), "bad_token");
    assert_eq!(DenyReason::Expired.code(), "expired");
    assert_eq!(DenyReason::Forbidden.code(), "forbidden");
}

#[test]
fn optional_roles_and_nbf_syntax() {
    let mut rule = protected();
    rule.requirement = Requirement::Token { aud: b"api".to_vec(), roles: Vec::new() };
    let p = Policy::new(vec![rule], vec![42; 32]).unwrap();
    // No roles required or supplied
    let v = request(b"Bearer eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjEwMCwiYXVkIjoiYXBpIn0.K3mEXjCXcd4HTRB1bNLai0sIOAgwIscDEZTiWFYBI-Q");
    forward(decide(&v, &p, 60));
    // Present roles must be a string array
    let v = request(b"Bearer eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjEwMCwiYXVkIjoiYXBpIiwicm9sZXMiOiJyZWFkIn0.OFhrtTSWhuJQKdpFk2UwAjkdB4jyckB6WHc8L3NzDN4");
    deny(decide(&v, &p, 60), 403, DenyReason::Forbidden);
    // Fractional nbf
    let v = request(b"Bearer eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjEwMCwiYXVkIjoiYXBpIiwibmJmIjoxLjB9.demEcOckZ-59hI_XRxjZ53rNEhdkegHYyZLrhiILu94");
    deny(decide(&v, &p, 60), 401, DenyReason::BadToken);
}
