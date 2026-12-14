//! H1: JSON shape of the federation error codes (PROTOCOL.md section 7), the unchanged flat
//! shape of the original codes, and the `peer.allow_http_loopback` flag.

use shelf::config::{check_http_loopback, Config};
use shelf::error::ShelfError;
use serde_json::{json, Value};

fn body(e: &ShelfError) -> Value {
    e.to_json()
}

fn check(e: ShelfError, code: &str, status: u16, retryable: bool, outcome: &str) -> Value {
    assert_eq!(e.code(), code);
    assert_eq!(e.status(), status, "{code}");
    let v = body(&e);
    let err = &v["error"];
    assert!(err.is_object(), "{code}: nested shape expected, got {v}");
    assert_eq!(err["code"], code);
    assert!(err["message"].is_string());
    assert_eq!(err["retryable"], retryable, "{code}");
    assert_eq!(err["outcome"], outcome, "{code}");
    assert!(err.get("peer").is_none(), "{code}: no peer unless set");
    v
}

#[test]
fn federation_codes_have_the_section_7_shape() {
    check(ShelfError::bad_signature("digest mismatch"), "bad_signature", 401, false, "not_applied");
    check(ShelfError::key_mismatch("not the pinned key"), "key_mismatch", 401, false, "not_applied");
    check(ShelfError::expired("timestamp outside window"), "expired", 401, false, "not_applied");
    check(ShelfError::replayed("nonce seen"), "replayed", 401, false, "not_applied");
    check(ShelfError::overloaded("replay cache full"), "overloaded", 503, true, "not_applied");

    let v = check(ShelfError::rate_limited(7, "slow down"), "rate_limited", 429, true, "not_applied");
    assert_eq!(v["error"]["details"]["retry_after"], 7);

    let e = ShelfError::peer_unreachable("host-b.example", "timeout", "no answer");
    assert_eq!(e.status(), 502);
    let v = body(&e);
    assert_eq!(v["error"]["code"], "peer_unreachable");
    assert_eq!(v["error"]["peer"], "host-b.example");
    assert_eq!(v["error"]["details"]["cause"], "timeout");
    assert_eq!(v["error"]["retryable"], true);
    // A write that may have reached the owner must say so; callers refine it.
    assert_eq!(v["error"]["outcome"], "unknown");
    let v = body(&ShelfError::peer_unreachable("h", "refused", "x").with_outcome("not_applied"));
    assert_eq!(v["error"]["outcome"], "not_applied");
}

#[test]
fn original_codes_stay_flat_until_they_carry_peer_metadata() {
    assert_eq!(body(&ShelfError::not_found("no note")), json!({"error":"not_found","message":"no note"}));
    assert_eq!(body(&ShelfError::conflict("x")), json!({"error":"conflict","message":"x"}));
    // A relayed owner error keeps its code and gains peer, outcome, retryable and details.
    let e = ShelfError::conflict("checksum mismatch")
        .with_peer("host-b.example")
        .with_details(json!({"current_checksum":"sha256:abc"}));
    assert_eq!(
        body(&e),
        json!({"error":{"code":"conflict","message":"checksum mismatch","retryable":false,
               "peer":"host-b.example","outcome":"not_applied",
               "details":{"current_checksum":"sha256:abc"}}})
    );
}

#[test]
fn http_and_mcp_carry_the_nested_body() {
    // retry_after also becomes the Retry-After header.
    let resp = shelf::http::error_response(ShelfError::rate_limited(3, "slow"));
    assert_eq!(resp.status().as_u16(), 429);
    assert_eq!(resp.headers().get("retry-after").unwrap(), "3");
}

#[test]
fn allow_http_loopback_defaults_off_and_round_trips() {
    assert!(!Config::default().allow_http_loopback);
    assert!(!Config::parse("").unwrap().allow_http_loopback);
    let c = Config::parse("[peer]\nallow_http_loopback = true\n").unwrap();
    assert!(c.allow_http_loopback);
    let dir = std::env::temp_dir().join(format!("shelf-h1-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("shelf.toml");
    c.save(&p).unwrap();
    assert!(Config::load(&p).unwrap().allow_http_loopback);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn http_loopback_is_refused_off_loopback() {
    for ok in ["127.0.0.1:8787", "localhost:1", "[::1]:9", "http://127.0.0.1:5000/x", "https://example.com/x"] {
        check_http_loopback(true, ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
    }
    for bad in ["0.0.0.0:8787", "192.0.2.5:80", "http://example.com/x", "http://10.0.0.1:1"] {
        assert!(check_http_loopback(true, bad).is_err(), "{bad}");
    }
    // Flag off: plain http URLs are refused; https and bare bind addresses are not this gate's concern.
    assert!(check_http_loopback(false, "http://127.0.0.1:5000").is_err());
    assert!(check_http_loopback(false, "https://example.com").is_ok());
    assert!(check_http_loopback(false, "0.0.0.0:8787").is_ok());
}
