//! Helpers for the two-server access-request tests (`access_e2e.rs`): real servers on
//! 127.0.0.1:0 (loopback http, `allow_http_loopback`), a viewer client with a session and CSRF,
//! API and MCP callers, and hand-signed peer requests.
#![allow(dead_code)]

use std::{
    fs,
    net::SocketAddr,
    path::PathBuf,
    sync::atomic::{AtomicU32, Ordering},
};

use axum::{body::Body, http::Request, Router};
use serde_json::{json, Value};
use vault::{
    config::hash_token,
    peer::{identity::Identity, sig},
    util,
};
use tower::ServiceExt;

use super::{login, send, Resp, CSRF, PW};

static N: AtomicU32 = AtomicU32::new(0);

pub const T_ALICE: &str = "alice-e2e-token-0123456789-abcdef";
pub const T_CAROL: &str = "carol-e2e-token-0123456789-abcdef";
pub const T_BOB_AGENT: &str = "bob-agent-e2e-token-0123456789-abcdef";
pub const T_BOB_PLAIN: &str = "bob-plain-e2e-token-0123456789-abcdef";
pub const T_ROOT1: &str = "root1-e2e-token-0123456789-abcdef";
pub const T_ROOT2: &str = "root2-e2e-token-0123456789-abcdef";

/// One running server.
pub struct Srv {
    pub dir: PathBuf,
    pub host: String,
    pub app: Router,
}

pub fn tmp(label: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vault-e2e-{}-{}-{label}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("notes")).unwrap();
    d
}

/// Bind first (a server's name is its address), write the config, then serve.
pub async fn spawn(label: &str, cfg: impl FnOnce(&str) -> String) -> Srv {
    let dir = tmp(label);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    fs::write(dir.join("vault.toml"), cfg(&host)).unwrap();
    let app = vault::http::app(&dir).unwrap();
    let serve = app.clone();
    tokio::spawn(async move {
        axum::serve(listener, serve.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    Srv { dir, host, app }
}

/// S1 config: users alice and carol (root scope, so the alias is the only barrier), an admin.
pub fn s1_cfg(host: &str, extra: &str) -> String {
    let h = vault::auth::hash_password(PW).unwrap();
    format!(
        r#"trust_proxy = ["127.0.0.1"]

[peer]
allow_http_loopback = true
host = "{host}"

[access]
{extra}

[[users]]
name = "root"
role = "admin"
password_hash = "{h}"
grants = [{{ folder = "", access = "readwrite" }}]

[[users]]
name = "alice"
password_hash = "{h}"
grants = [{{ folder = "", access = "readwrite" }}]

[[users]]
name = "carol"
password_hash = "{h}"
grants = [{{ folder = "", access = "readwrite" }}]

[[tokens]]
label = "alice"
user = "alice"
sha256 = "{a}"
grants = [{{ folder = "", access = "readwrite" }}]

[[tokens]]
label = "carol"
user = "carol"
sha256 = "{c}"
grants = [{{ folder = "", access = "readwrite" }}]

[[tokens]]
label = "root"
user = "root"
sha256 = "{r}"
grants = [{{ folder = "", access = "readwrite" }}]
"#,
        a = hash_token(T_ALICE),
        c = hash_token(T_CAROL),
        r = hash_token(T_ROOT1),
    )
}

/// What S2's config looks like; change it and `write` it again to simulate admin changes.
#[derive(Clone)]
pub struct S2Cfg {
    /// Folders of bob's with `delegate = true` (readwrite).
    pub delegate: Vec<String>,
    pub bob_disabled: bool,
    pub extra: String,
}

impl Default for S2Cfg {
    fn default() -> Self {
        S2Cfg { delegate: vec!["projects".into()], bob_disabled: false, extra: String::new() }
    }
}

impl S2Cfg {
    pub fn text(&self, host: &str) -> String {
        let h = vault::auth::hash_password(PW).unwrap();
        let mut grants = String::new();
        for d in &self.delegate {
            grants.push_str(&format!("[[users.grants]]\nfolder = \"{d}\"\naccess = \"readwrite\"\ndelegate = true\n"));
        }
        grants.push_str("[[users.grants]]\nfolder = \"private\"\naccess = \"readwrite\"\n");
        let status = if self.bob_disabled { "status = \"disabled\"\n" } else { "" };
        format!(
            r#"trust_proxy = ["127.0.0.1"]

[peer]
allow_http_loopback = true
host = "{host}"

[access]
{extra}

[[users]]
name = "root"
role = "admin"
password_hash = "{h}"
grants = [{{ folder = "", access = "readwrite" }}]

[[users]]
name = "bob"
password_hash = "{h}"
{status}{grants}
[[users]]
name = "erin"
password_hash = "{h}"
[[users.grants]]
folder = "erin-docs"
access = "readwrite"
delegate = true
[[users.grants]]
folder = "inbox/to-erin"
access = "readwrite"

[[tokens]]
label = "root"
user = "root"
sha256 = "{r}"
grants = [{{ folder = "", access = "readwrite" }}]

[[tokens]]
label = "bob-agent"
user = "bob"
sha256 = "{ba}"
answer_access = true
grants = [{{ folder = "", access = "readwrite" }}]

[[tokens]]
label = "bob-plain"
user = "bob"
sha256 = "{bp}"
grants = [{{ folder = "", access = "readwrite" }}]
"#,
            extra = self.extra,
            r = hash_token(T_ROOT2),
            ba = hash_token(T_BOB_AGENT),
            bp = hash_token(T_BOB_PLAIN),
        )
    }

    pub fn write(&self, s2: &Srv) {
        fs::write(s2.dir.join("vault.toml"), self.text(&s2.host)).unwrap();
    }
}

/// S1 (alice, carol) and S2 (bob, erin, root) with notes on S2.
pub struct World {
    pub s1: Srv,
    pub s2: Srv,
    pub s2_cfg: S2Cfg,
}

impl World {
    pub async fn new(label: &str, s1_extra: &str, s2_cfg: S2Cfg) -> World {
        let c = s2_cfg.clone();
        let s2 = spawn(&format!("{label}-s2"), move |h| c.text(h)).await;
        for (rel, text) in [
            ("projects/pub/a.md", "# A\nthe public needle is here\n"),
            ("projects/other/x.md", "# X\nthe other needle\n"),
            ("private/p.md", "# P\nprivate needle\n"),
            ("erin-docs/e.md", "# E\nerin needle\n"),
            ("inbox/to-erin/mail.md", "---\ntype: todo\n---\nerin's mail\n"),
        ] {
            let p = s2.dir.join("notes").join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, text).unwrap();
        }
        let extra = s1_extra.to_string();
        let s1 = spawn(&format!("{label}-s1"), move |h| s1_cfg(h, &extra)).await;
        World { s1, s2, s2_cfg }
    }

    pub fn acting(&self, user: &str) -> String {
        format!("{user}@{}", self.s1.host)
    }
}

// ---- HTTP callers ----------------------------------------------------------------------------

pub async fn api(app: &Router, token: &str, op: &str, body: Value) -> (u16, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/{op}"))
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// One MCP tool call: `(is_error, parsed result or null, raw text)`.
pub async fn mcp(app: &Router, token: &str, name: &str, args: Value) -> (bool, Value, String) {
    let msg = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}});
    let req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from(msg.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let text = v["result"]["content"][0]["text"].as_str().unwrap_or("").to_string();
    (v["result"]["isError"].as_bool().unwrap_or(true), serde_json::from_str(&text).unwrap_or(Value::Null), text)
}

/// A logged-in viewer client (session cookie, CSRF double submit).
pub struct Web<'a> {
    pub srv: &'a Srv,
    pub session: String,
    pub ip: String,
}

impl<'a> Web<'a> {
    pub async fn login(srv: &'a Srv, user: &str, ip: &str) -> Web<'a> {
        let session = login(&srv.app, user, PW, ip).await;
        Web { srv, session, ip: ip.to_string() }
    }

    fn headers(&self, extra: &[(&'static str, String)]) -> Vec<(&'static str, String)> {
        let mut v = vec![
            ("content-type", "application/x-www-form-urlencoded".to_string()),
            ("cookie", format!("vault_csrf={CSRF}; {}", self.session)),
            ("x-forwarded-for", self.ip.clone()),
            ("host", self.srv.host.clone()),
        ];
        v.extend(extra.iter().cloned());
        v
    }

    pub async fn get(&self, uri: &str) -> Resp {
        send(&self.srv.app, "GET", uri, &self.headers(&[]), "").await
    }

    pub async fn post(&self, uri: &str, body: &str) -> Resp {
        send(&self.srv.app, "POST", uri, &self.headers(&[]), &format!("csrf={CSRF}&{body}")).await
    }

    pub async fn post_with(&self, uri: &str, body: &str, extra: &[(&'static str, String)]) -> Resp {
        send(&self.srv.app, "POST", uri, &self.headers(extra), &format!("csrf={CSRF}&{body}")).await
    }

    /// The confirmation code the detail page of `id` shows.
    pub async fn code_of(&self, id: &str) -> String {
        let r = self.get(&format!("/access/{id}")).await;
        let i = r.body.find("class=\"codebox\">").unwrap_or_else(|| panic!("no code in page: {}", r.body));
        let rest = &r.body[i + "class=\"codebox\">".len()..];
        rest[..rest.find('<').unwrap()].to_string()
    }
}

// ---- hand-signed peer requests --------------------------------------------------------------------

pub struct Raw {
    pub status: u16,
    pub body: Vec<u8>,
}

impl Raw {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    pub fn code(&self) -> String {
        match &self.json()["error"] {
            Value::String(s) => s.clone(),
            e => e["code"].as_str().unwrap_or("").to_string(),
        }
    }
}

/// A POST to `/v1/peer/access/<op>` on `srv`, signed as `keyid_host` with `signer`, acting user
/// `acting`. Everything the sender claims is a parameter, so tests can lie.
pub async fn signed(srv: &Srv, op: &str, keyid_host: &str, signer: &Identity, acting: &str, nonce: &str, raw: Vec<u8>) -> Raw {
    signed_at(srv, op, keyid_host, signer, acting, nonce, raw, None, util::now_secs()).await
}

/// `sent` replaces the body after signing (a tampered message); `created` is the signature time.
pub async fn signed_at(srv: &Srv, op: &str, keyid_host: &str, signer: &Identity, acting: &str, nonce: &str, raw: Vec<u8>, sent: Option<Vec<u8>>, created: u64) -> Raw {
    let path = format!("/v1/peer/access/{op}");
    let h = sig::sign_vault_request(signer.signing_key(), keyid_host, "POST", &srv.host, &path, None, &raw, Some(acting), created, nonce).unwrap();
    let req = Request::builder()
        .method("POST")
        .uri(&path)
        .header("host", &srv.host)
        .header("content-type", "application/json")
        .header("content-digest", h.content_digest)
        .header(sig::ACTING_USER, acting)
        .header("signature-input", h.signed.signature_input)
        .header("signature", h.signed.signature)
        .body(Body::from(sent.unwrap_or(raw)))
        .unwrap();
    let resp = srv.app.clone().oneshot(req).await.unwrap();
    let status = resp.status().as_u16();
    let body = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap().to_vec();
    Raw { status, body }
}

pub fn rid(n: u32) -> String {
    format!("ar_01HZZZZZZZZZZZZZZZZZZZ{n:04}")
}

pub fn req_body(id: &str, to: &str, from: &str, level: &str, paths: &[&str]) -> Value {
    json!({ "v": 1, "request_id": id, "to": to, "from": from, "paths": paths, "level": level, "reason": "please" })
}
