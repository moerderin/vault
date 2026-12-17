//! F1: server identity (PROTOCOL section 1). Temp dirs only.

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::atomic::{AtomicU32, Ordering},
};

use axum::{body::Body, http::Request};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::Value;
use sha2::{Digest, Sha256};
use vault::peer::identity::{self, Identity};
use tower::ServiceExt;

static N: AtomicU32 = AtomicU32::new(0);

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vault-peer-identity-{}-{}-{name}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("notes")).unwrap();
    d
}

/// sha256 of the raw key as lowercase hex, computed here without the code under test.
fn indep_fingerprint(raw: &[u8]) -> String {
    Sha256::digest(raw).iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn key_file_is_created_with_mode_0600_in_a_0700_dir() {
    let d = tmp("mode");
    let id = Identity::load_or_create(&d).unwrap();
    let path = identity::key_path(&d);
    assert_eq!(path, d.join("keys").join("server.ed25519"));
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(path.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
    // No temp file left behind.
    let names: Vec<_> = fs::read_dir(path.parent().unwrap()).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(names.len(), 1, "{names:?}");
    drop(id);
}

#[test]
fn kid_and_fingerprint_match_independent_sha256() {
    let d = tmp("kid");
    let id = Identity::load_or_create(&d).unwrap();
    let raw = id.public_bytes();
    let expect = indep_fingerprint(&raw);
    assert_eq!(expect.len(), 64);
    assert_eq!(id.fingerprint(), expect);
    assert_eq!(id.kid(), &expect[..16]);
    let groups = id.fingerprint_groups();
    let parts: Vec<&str> = groups.split(' ').collect();
    assert_eq!(parts.len(), 16);
    assert!(parts.iter().all(|p| p.len() == 4));
    assert_eq!(parts.concat(), expect);
    // The base64url public key decodes to the same raw bytes.
    assert_eq!(URL_SAFE_NO_PAD.decode(id.public_b64()).unwrap(), raw);
    assert_eq!(identity::decode_public(&id.public_b64()).unwrap().to_bytes(), raw);
}

#[test]
fn reload_gives_the_same_key_and_never_rewrites_it() {
    let d = tmp("reload");
    let a = Identity::load_or_create(&d).unwrap();
    let before = fs::read(identity::key_path(&d)).unwrap();
    let b = Identity::load_or_create(&d).unwrap();
    assert_eq!(a.public_bytes(), b.public_bytes());
    assert_eq!(a.signing_key().to_bytes(), b.signing_key().to_bytes());
    assert_eq!(before, fs::read(identity::key_path(&d)).unwrap());
    // Two data dirs give two different identities.
    let other = Identity::load_or_create(&tmp("reload2")).unwrap();
    assert_ne!(a.public_bytes(), other.public_bytes());
}

#[test]
fn damaged_key_file_is_an_error_and_is_not_overwritten() {
    let d = tmp("bad");
    fs::create_dir_all(d.join("keys")).unwrap();
    fs::write(identity::key_path(&d), "not a key").unwrap();
    assert!(Identity::load_or_create(&d).is_err());
    assert_eq!(fs::read_to_string(identity::key_path(&d)).unwrap(), "not a key");
}

#[test]
fn loose_permissions_are_tightened_on_load() {
    let d = tmp("loose");
    Identity::load_or_create(&d).unwrap();
    let p = identity::key_path(&d);
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    Identity::load_or_create(&d).unwrap();
    assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn fingerprint_comparison_ignores_spacing_and_case() {
    let id = Identity::generate();
    let typed = id.fingerprint_groups().to_ascii_uppercase().replace(' ', "-");
    assert!(identity::fingerprints_match(&typed, &id.fingerprint()));
    assert!(!identity::fingerprints_match("abcd", "abcd"), "short strings never match");
    let mut other = id.fingerprint();
    other.replace_range(0..1, if other.starts_with('0') { "1" } else { "0" });
    assert!(!identity::fingerprints_match(&other, &id.fingerprint()));
}

#[test]
fn bad_public_keys_are_rejected() {
    assert!(identity::decode_public("!!!").is_err());
    assert!(identity::decode_public("AAAA").is_err()); // wrong length
}

#[tokio::test]
async fn well_known_serves_the_discovery_document_without_auth() {
    let d = tmp("wk");
    fs::write(d.join("vault.toml"), "[peer]\nhost = \"host-a.example\"\n").unwrap();
    let app = vault::http::app(&d).unwrap();
    let mut req = Request::builder()
        .uri("/.well-known/vault")
        .header("host", "Host-A.example")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(axum::extract::ConnectInfo("127.0.0.1:1".parse::<std::net::SocketAddr>().unwrap()));
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    let body = axum::body::to_bytes(resp.into_body(), 1 << 16).await.unwrap();
    let v: Value = serde_json::from_slice(&body).unwrap();
    let id = Identity::load_or_create(&d).unwrap();
    assert_eq!(v["protocol"], "vault/1");
    assert_eq!(v["server"], "host-a.example");
    assert_eq!(v["key"]["alg"], "Ed25519");
    assert_eq!(v["key"]["kid"], id.kid());
    assert_eq!(v["key"]["public"], id.public_b64());
    let raw = URL_SAFE_NO_PAD.decode(v["key"]["public"].as_str().unwrap()).unwrap();
    assert_eq!(raw.len(), 32);
    assert_eq!(v["key"]["fingerprint"].as_str().unwrap().replace(' ', ""), indep_fingerprint(&raw));
    // The private seed never appears in the document.
    let seed = URL_SAFE_NO_PAD.encode(id.signing_key().to_bytes());
    assert!(!String::from_utf8_lossy(&body).contains(&seed));
}

async fn wk_status(d: &PathBuf, host: &str) -> (u16, Value) {
    let app = vault::http::app(d).unwrap();
    let mut req = Request::builder().uri("/.well-known/vault").header("host", host).body(Body::empty()).unwrap();
    req.extensions_mut().insert(axum::extract::ConnectInfo("127.0.0.1:1".parse::<std::net::SocketAddr>().unwrap()));
    let resp = app.oneshot(req).await.unwrap();
    let st = resp.status().as_u16();
    let body = axum::body::to_bytes(resp.into_body(), 1 << 16).await.unwrap();
    (st, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

// SR5 #4/#5: without `[peer] host` a public server must not trust the Host header, and with it
// set, a request for any other name is refused.
#[tokio::test]
async fn well_known_refuses_when_host_is_unset_or_does_not_match() {
    let d = tmp("wk-unset");
    let (st, v) = wk_status(&d, "evil.example").await;
    assert_eq!(st, 403, "{v}");
    assert_eq!(v["error"]["details"]["reason"], "peer_host_unset");
    let d = tmp("wk-mismatch");
    fs::write(d.join("vault.toml"), "[peer]\nhost = \"host-a.example\"\n").unwrap();
    let (st, v) = wk_status(&d, "evil.example").await;
    assert_eq!(st, 401, "{v}");
    assert_eq!(v["error"]["details"]["reason"], "authority_mismatch");
    let (st, _) = wk_status(&d, "host-a.example").await;
    assert_eq!(st, 200);
}
