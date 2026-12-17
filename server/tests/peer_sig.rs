//! F3: RFC 9421 signing. Includes the RFC 9421 appendix B.2.6 Ed25519 test vector and a tamper
//! test for every covered component.

use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::SigningKey;
use vault::{
    error::Kind,
    peer::{
        identity::Identity,
        sig::{self, Msg, ParamList, ParamVal, ACTING_USER},
    },
};

// ---- RFC 9421 appendix B.2.6 -----------------------------------------------------------------

/// test-key-ed25519 (RFC 9421 appendix B.1.4): PKCS#8 private key and SPKI public key.
const RFC_PRIV_PKCS8: &str = "MC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF";
const RFC_PUB_SPKI: &str = "MCowBQYDK2VwAyEAJrQLj5P/89iXES9+vFgrIy29clF9CC/oPPsw3c5D0bs=";
const RFC_SIGNATURE: &str = "wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==";
const RFC_SIG_INPUT: &str =
    r#"sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519""#;

fn rfc_key() -> SigningKey {
    let der = STANDARD.decode(RFC_PRIV_PKCS8).unwrap();
    assert_eq!(der.len(), 48);
    let seed: [u8; 32] = der[16..].try_into().unwrap();
    SigningKey::from_bytes(&seed)
}

fn rfc_msg() -> Msg {
    Msg::new("POST", "example.com", "/foo", Some("param=Value&Pet=dog"))
        .with_header("Host", "example.com")
        .with_header("Date", "Tue, 20 Apr 2021 02:07:55 GMT")
        .with_header("Content-Type", "application/json")
        .with_header("Content-Digest", "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:")
        .with_header("Content-Length", "18")
}

const RFC_COMPONENTS: [&str; 6] = ["date", "@method", "@path", "@authority", "content-type", "content-length"];

fn rfc_params() -> ParamList {
    ParamList(vec![
        ("created".into(), ParamVal::Int(1618884473)),
        ("keyid".into(), ParamVal::Str("test-key-ed25519".into())),
    ])
}

#[test]
fn rfc9421_b26_key_pair_is_consistent() {
    let spki = STANDARD.decode(RFC_PUB_SPKI).unwrap();
    assert_eq!(&spki[spki.len() - 32..], rfc_key().verifying_key().to_bytes(), "public key derives from the private key");
}

#[test]
fn rfc9421_b26_signature_base_matches() {
    let base = sig::signature_base(&rfc_msg(), &RFC_COMPONENTS, &rfc_params()).unwrap();
    let expect = "\"date\": Tue, 20 Apr 2021 02:07:55 GMT\n\
\"@method\": POST\n\
\"@path\": /foo\n\
\"@authority\": example.com\n\
\"content-type\": application/json\n\
\"content-length\": 18\n\
\"@signature-params\": (\"date\" \"@method\" \"@path\" \"@authority\" \"content-type\" \"content-length\");created=1618884473;keyid=\"test-key-ed25519\"";
    assert_eq!(base, expect);
}

#[test]
fn rfc9421_b26_signing_reproduces_the_published_signature() {
    let out = sig::sign_with(&rfc_msg(), &RFC_COMPONENTS, &rfc_params(), "sig-b26", &rfc_key()).unwrap();
    assert_eq!(out.signature_input, RFC_SIG_INPUT);
    assert_eq!(out.signature, format!("sig-b26=:{RFC_SIGNATURE}:"));
}

#[test]
fn rfc9421_b26_published_signature_verifies_and_tampering_breaks_it() {
    let parsed = sig::parse(RFC_SIG_INPUT, &format!("sig-b26=:{RFC_SIGNATURE}:"), "sig-b26").unwrap();
    assert_eq!(parsed.components, RFC_COMPONENTS);
    assert_eq!(parsed.params.created, Some(1618884473));
    assert_eq!(parsed.params.keyid.as_deref(), Some("test-key-ed25519"));
    let key = rfc_key().verifying_key();
    sig::verify(&rfc_msg(), &parsed, &key).unwrap();
    // Change each covered component in turn.
    let mut m = rfc_msg();
    m.method = "PUT".into();
    assert!(sig::verify(&m, &parsed, &key).is_err());
    let mut m = rfc_msg();
    m.authority = "evil.example".into();
    assert!(sig::verify(&m, &parsed, &key).is_err());
    let mut m = rfc_msg();
    m.path = "/bar".into();
    assert!(sig::verify(&m, &parsed, &key).is_err());
    for (h, v) in [("Date", "Tue, 20 Apr 2021 02:07:56 GMT"), ("Content-Type", "text/plain"), ("Content-Length", "19")] {
        let mut m = rfc_msg();
        for e in m.headers.iter_mut().filter(|(k, _)| k == h) {
            e.1 = v.into();
        }
        assert!(sig::verify(&m, &parsed, &key).is_err(), "{h}");
    }
    // The query is not covered in B.2.6, so changing it must not matter.
    let mut m = rfc_msg();
    m.query = Some("other=1".into());
    sig::verify(&m, &parsed, &key).unwrap();
    // A changed parameter in Signature-Input breaks it.
    let altered = RFC_SIG_INPUT.replace("1618884473", "1618884474");
    let p2 = sig::parse(&altered, &format!("sig-b26=:{RFC_SIGNATURE}:"), "sig-b26").unwrap();
    assert!(sig::verify(&rfc_msg(), &p2, &key).is_err());
    // Wrong key.
    assert!(sig::verify(&rfc_msg(), &parsed, &Identity::generate().verifying_key()).is_err());
}

// ---- Vault profile ---------------------------------------------------------------------------

const BODY: &[u8] = br#"{"path":"projects/demo/a.md"}"#;
const CREATED: u64 = 1_765_600_000;

struct Signed {
    msg: Msg,
    parsed: sig::ParsedSignature,
    key: Identity,
}

fn signed(acting: Option<&str>, body: &[u8]) -> Signed {
    let id = Identity::generate();
    let h = sig::sign_vault_request(
        id.signing_key(),
        "host-a.example",
        "POST",
        "host-b.example",
        "/v1/peer/op/read",
        Some("a=1&b=2"),
        body,
        acting,
        CREATED,
        "bm9uY2Vub25jZW5vbmNlMQ",
    )
    .unwrap();
    let mut msg = Msg::new("POST", "host-b.example", "/v1/peer/op/read", Some("a=1&b=2")).with_header("Content-Digest", &h.content_digest);
    if let Some(u) = &h.vault_acting_user {
        msg = msg.with_header("Vault-Acting-User", u);
    }
    let parsed = sig::parse(&h.signed.signature_input, &h.signed.signature, sig::LABEL).unwrap();
    Signed { msg, parsed, key: id }
}

#[test]
fn vault_request_signs_and_verifies_with_the_protocol_component_order() {
    let s = signed(Some("bob@example.net"), BODY);
    let comps: Vec<&str> = s.parsed.components.iter().map(String::as_str).collect();
    assert_eq!(comps, ["@method", "@authority", "@path", "@query", "content-digest", "vault-acting-user"]);
    sig::validate_vault(&s.parsed, true).unwrap();
    assert_eq!(s.parsed.params.created, Some(CREATED));
    assert_eq!(s.parsed.params.expires, Some(CREATED + 60));
    assert_eq!(s.parsed.params.alg.as_deref(), Some("ed25519"));
    assert_eq!(s.parsed.params.tag.as_deref(), Some("vault/1"));
    let keyid = s.parsed.params.keyid.clone().unwrap();
    assert_eq!(keyid, format!("host-a.example:{}", s.key.kid()));
    assert_eq!(sig::split_keyid(&keyid).unwrap(), ("host-a.example", s.key.kid().as_str()));
    sig::verify_request(&s.msg, BODY, &s.parsed, &s.key.verifying_key()).unwrap();
}

#[test]
fn input_header_has_the_documented_shape() {
    let id = Identity::generate();
    let h = sig::sign_vault_request(id.signing_key(), "host-a.example", "GET", "h.example", "/x", None, b"", None, CREATED, "n").unwrap();
    let want = format!(
        "vault=(\"@method\" \"@authority\" \"@path\" \"@query\" \"content-digest\");created={CREATED};expires={};nonce=\"n\";keyid=\"host-a.example:{}\";alg=\"ed25519\";tag=\"vault/1\"",
        CREATED + 60,
        id.kid()
    );
    assert_eq!(h.signed.signature_input, want);
    assert!(h.signed.signature.starts_with("vault=:") && h.signed.signature.ends_with(':'));
    assert_eq!(h.vault_acting_user, None);
}

#[test]
fn empty_get_body_digest_is_the_known_sha256_of_nothing() {
    assert_eq!(sig::content_digest(b""), "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:");
    sig::verify_content_digest(&sig::content_digest(b""), b"").unwrap();
    // Other members are ignored, a missing sha-256 member is an error.
    let both = format!("sha-512=:AAAA:, {}", sig::content_digest(b"x"));
    sig::verify_content_digest(&both, b"x").unwrap();
    assert!(sig::verify_content_digest("sha-512=:AAAA:", b"x").is_err());
    assert!(sig::verify_content_digest("sha-256=nope", b"x").is_err());
}

#[test]
fn handshake_form_omits_the_acting_user() {
    let s = signed(None, BODY);
    sig::validate_vault(&s.parsed, false).unwrap();
    assert!(sig::validate_vault(&s.parsed, true).is_err(), "folder operations need vault-acting-user");
    sig::verify_request(&s.msg, BODY, &s.parsed, &s.key.verifying_key()).unwrap();
}

fn assert_bad(r: vault::error::Result<()>, what: &str) {
    let e = r.expect_err(what);
    assert_eq!(e.kind, Kind::BadSignature, "{what}: {}", e.message);
}

#[test]
fn tamper_method() {
    let mut s = signed(Some("bob@example.net"), BODY);
    s.msg.method = "GET".into();
    assert_bad(sig::verify_request(&s.msg, BODY, &s.parsed, &s.key.verifying_key()), "@method");
}

#[test]
fn tamper_authority() {
    let mut s = signed(Some("bob@example.net"), BODY);
    s.msg.authority = "evil.example".into();
    assert_bad(sig::verify_request(&s.msg, BODY, &s.parsed, &s.key.verifying_key()), "@authority");
}

#[test]
fn authority_case_does_not_matter() {
    let mut s = signed(Some("bob@example.net"), BODY);
    s.msg.authority = "HOST-B.Example".into();
    sig::verify_request(&s.msg, BODY, &s.parsed, &s.key.verifying_key()).unwrap();
}

#[test]
fn tamper_path() {
    let mut s = signed(Some("bob@example.net"), BODY);
    s.msg.path = "/v1/peer/op/write".into();
    assert_bad(sig::verify_request(&s.msg, BODY, &s.parsed, &s.key.verifying_key()), "@path");
}

#[test]
fn tamper_query() {
    let mut s = signed(Some("bob@example.net"), BODY);
    s.msg.query = Some("a=1&b=3".into());
    assert_bad(sig::verify_request(&s.msg, BODY, &s.parsed, &s.key.verifying_key()), "@query");
    s.msg.query = None;
    assert_bad(sig::verify_request(&s.msg, BODY, &s.parsed, &s.key.verifying_key()), "@query removed");
}

#[test]
fn tamper_content_digest_header_and_body() {
    // 1. Body changed, digest header untouched: the digest check catches it.
    let s = signed(Some("bob@example.net"), BODY);
    assert_bad(sig::verify_request(&s.msg, b"{\"path\":\"private/secret.md\"}", &s.parsed, &s.key.verifying_key()), "body");
    // 2. Digest header replaced to match a new body: the signature catches it.
    let mut s = signed(Some("bob@example.net"), BODY);
    let other = b"{\"path\":\"private/secret.md\"}";
    for h in s.msg.headers.iter_mut().filter(|(k, _)| k == "Content-Digest") {
        h.1 = sig::content_digest(other);
    }
    assert_bad(sig::verify_request(&s.msg, other, &s.parsed, &s.key.verifying_key()), "content-digest header");
    // 3. Digest header removed.
    let mut s = signed(Some("bob@example.net"), BODY);
    s.msg.headers.retain(|(k, _)| k != "Content-Digest");
    assert_bad(sig::verify_request(&s.msg, BODY, &s.parsed, &s.key.verifying_key()), "content-digest missing");
}

#[test]
fn tamper_acting_user() {
    let mut s = signed(Some("bob@example.net"), BODY);
    for h in s.msg.headers.iter_mut().filter(|(k, _)| k == "Vault-Acting-User") {
        h.1 = "admin@host-b.example".into();
    }
    assert_bad(sig::verify_request(&s.msg, BODY, &s.parsed, &s.key.verifying_key()), "vault-acting-user");
    let mut s = signed(Some("bob@example.net"), BODY);
    s.msg.headers.retain(|(k, _)| k != "Vault-Acting-User");
    assert_bad(sig::verify_request(&s.msg, BODY, &s.parsed, &s.key.verifying_key()), "vault-acting-user removed");
    assert_eq!(ACTING_USER, "vault-acting-user");
}

#[test]
fn tamper_signature_parameters_and_key() {
    let id = Identity::generate();
    let h = sig::sign_vault_request(id.signing_key(), "host-a.example", "POST", "host-b.example", "/p", None, BODY, None, CREATED, "abc").unwrap();
    let msg = Msg::new("POST", "host-b.example", "/p", None).with_header("content-digest", &h.content_digest);
    let key = id.verifying_key();
    for (from, to) in [
        (format!("created={CREATED}"), format!("created={}", CREATED + 1)),
        (format!("expires={}", CREATED + 60), format!("expires={}", CREATED + 3600)),
        ("nonce=\"abc\"".to_string(), "nonce=\"abd\"".to_string()),
        ("host-a.example:".to_string(), "other-host.example:".to_string()),
        ("tag=\"vault/1\"".to_string(), "tag=\"vault/2\"".to_string()),
    ] {
        let altered = h.signed.signature_input.replace(&from, &to);
        assert_ne!(altered, h.signed.signature_input, "{from}");
        let p = sig::parse(&altered, &h.signed.signature, sig::LABEL).unwrap();
        assert_bad(sig::verify_request(&msg, BODY, &p, &key), &from);
    }
    // Dropping a covered component from the input list also breaks it.
    let altered = h.signed.signature_input.replace(" \"@query\"", "");
    let p = sig::parse(&altered, &h.signed.signature, sig::LABEL).unwrap();
    assert_bad(sig::verify_request(&msg, BODY, &p, &key), "component dropped");
    assert!(sig::validate_vault(&p, false).is_err());
    // A different signer's key does not verify.
    let p = sig::parse(&h.signed.signature_input, &h.signed.signature, sig::LABEL).unwrap();
    assert_bad(sig::verify_request(&msg, BODY, &p, &Identity::generate().verifying_key()), "wrong key");
}

#[test]
fn validate_vault_rejects_off_profile_signatures() {
    let id = Identity::generate();
    let msg = Msg::new("GET", "h.example", "/x", None).with_header("content-digest", &sig::content_digest(b""));
    let keyid = sig::keyid_for("host-a.example", &id.public_bytes());
    let comps = ["@method", "@authority", "@path", "@query", "content-digest"];
    let mk = |params: Vec<(&str, ParamVal)>, comps: &[&str]| {
        let list = ParamList(params.into_iter().map(|(k, v)| (k.to_string(), v)).collect());
        let h = sig::sign_with(&msg, comps, &list, sig::LABEL, id.signing_key()).unwrap();
        sig::parse(&h.signature_input, &h.signature, sig::LABEL).unwrap()
    };
    let s = |v: &str| ParamVal::Str(v.to_string());
    let good = || {
        vec![
            ("created", ParamVal::Int(100)),
            ("expires", ParamVal::Int(160)),
            ("nonce", s("n")),
            ("keyid", s(&keyid)),
            ("alg", s("ed25519")),
            ("tag", s("vault/1")),
        ]
    };
    sig::validate_vault(&mk(good(), &comps), false).unwrap();
    let swap = |k: &str, v: ParamVal| {
        let mut g = good();
        for e in g.iter_mut().filter(|(n, _)| *n == k) {
            e.1 = v.clone();
        }
        g
    };
    assert!(sig::validate_vault(&mk(swap("alg", s("rsa-pss-sha512")), &comps), false).is_err());
    assert!(sig::validate_vault(&mk(swap("tag", s("other")), &comps), false).is_err());
    assert!(sig::validate_vault(&mk(swap("expires", ParamVal::Int(100_000)), &comps), false).is_err(), "validity over 60 s");
    assert!(sig::validate_vault(&mk(swap("expires", ParamVal::Int(100)), &comps), false).is_err());
    assert!(sig::validate_vault(&mk(swap("keyid", s("nocolon")), &comps), false).is_err());
    assert!(sig::validate_vault(&mk(swap("nonce", s("")), &comps), false).is_err());
    let mut no_nonce = good();
    no_nonce.retain(|(k, _)| *k != "nonce");
    assert!(sig::validate_vault(&mk(no_nonce, &comps), false).is_err());
    // Wrong order or a missing component.
    let reordered = ["@authority", "@method", "@path", "@query", "content-digest"];
    assert!(sig::validate_vault(&mk(good(), &reordered), false).is_err());
    assert!(sig::validate_vault(&mk(good(), &comps[..4]), false).is_err());
}

#[test]
fn parser_handles_multiple_labels_and_rejects_garbage() {
    let id = Identity::generate();
    let h = sig::sign_vault_request(id.signing_key(), "a.example", "GET", "b.example", "/", None, b"", None, CREATED, "n").unwrap();
    let input = format!("other=(\"@method\");created=1, {}", h.signed.signature_input);
    let sigs = format!("other=:AAAA:, {}", h.signed.signature);
    let p = sig::parse(&input, &sigs, sig::LABEL).unwrap();
    assert_eq!(p.components.len(), 5);
    assert!(sig::parse(&input, &sigs, "missing").is_err());
    for bad_input in ["", "vault", "vault=@method", "vault=(\"@method\";sf)", "vault=(@method)", "vault=(\"@method\");created", "vault=(\"@method\" \"x"] {
        let r = sig::parse(bad_input, &h.signed.signature, sig::LABEL);
        if let Ok(p) = &r {
            // `created` with no value is syntactically a boolean; it just is not a usable timestamp.
            assert_eq!(p.params.created, None, "{bad_input}");
        }
    }
    for bad_sig in ["vault=AAAA", "vault=:!!!:", ""] {
        assert!(sig::parse(&h.signed.signature_input, bad_sig, sig::LABEL).is_err(), "{bad_sig}");
    }
    // Duplicate labels are refused.
    let dup = format!("{0}, {0}", h.signed.signature_input);
    assert!(sig::parse(&dup, &h.signed.signature, sig::LABEL).is_err());
    // Duplicate covered component, uppercase component, and an uncovered missing header.
    let m = Msg::new("GET", "h", "/", None);
    assert!(sig::signature_base(&m, &["@method", "@method"], &ParamList::default()).is_err());
    assert!(sig::signature_base(&m, &["Date"], &ParamList::default()).is_err());
    assert!(sig::signature_base(&m, &["date"], &ParamList::default()).is_err());
    assert!(sig::signature_base(&m, &["@status"], &ParamList::default()).is_err());
}

#[test]
fn quoted_parameters_with_escapes_round_trip() {
    let id = Identity::generate();
    let m = Msg::new("GET", "h.example", "/", None);
    let params = ParamList(vec![("keyid".into(), ParamVal::Str("a\"b\\c".into())), ("created".into(), ParamVal::Int(5))]);
    let h = sig::sign_with(&m, &["@method"], &params, "x", id.signing_key()).unwrap();
    assert!(h.signature_input.contains(r#"keyid="a\"b\\c""#));
    let p = sig::parse(&h.signature_input, &h.signature, "x").unwrap();
    assert_eq!(p.params.keyid.as_deref(), Some("a\"b\\c"));
    sig::verify(&m, &p, &id.verifying_key()).unwrap();
}
