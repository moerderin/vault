//! Federation: HTTP Message Signatures (RFC 9421) with Ed25519, hand-rolled for the small fixed
//! profile of PROTOCOL section 3. Signature base, `Signature-Input`/`Signature` parsing, and
//! `Content-Digest` (RFC 9530, sha-256). No network, no clock: callers pass `created` and nonce.
//!
//! Supported components: the derived `@method`, `@authority`, `@path`, `@query` and plain header
//! fields (no `;sf`, `;key`, `;req` parameters). The generic functions follow RFC 9421 closely
//! enough to reproduce the appendix B.2.6 test vector; `sign_vault_request` and
//! `validate_vault` add the Vault profile on top.

use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::{
    error::{Result, VaultError},
    peer::identity,
};

/// Signature label used on every Vault request.
pub const LABEL: &str = "vault";
/// `tag` parameter of every Vault signature.
pub const TAG: &str = "vault/1";
/// Seconds a signature stays valid (`expires = created + 60`).
pub const VALIDITY_SECS: u64 = 60;
/// Components every Vault request covers, in order.
pub const BASE_COMPONENTS: [&str; 5] = ["@method", "@authority", "@path", "@query", "content-digest"];
/// Added after the base components on folder operations.
pub const ACTING_USER: &str = "vault-acting-user";

fn bad(msg: impl Into<String>) -> VaultError {
    VaultError::bad_signature(msg)
}

/// The parts of an HTTP request that signatures cover. `query` is without the leading `?`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Msg {
    pub method: String,
    pub authority: String,
    pub path: String,
    pub query: Option<String>,
    /// Header fields as received (names in any case).
    pub headers: Vec<(String, String)>,
}

impl Msg {
    pub fn new(method: &str, authority: &str, path: &str, query: Option<&str>) -> Msg {
        Msg {
            method: method.to_string(),
            authority: authority.to_string(),
            path: path.to_string(),
            query: query.map(str::to_string),
            headers: Vec::new(),
        }
    }

    pub fn with_header(mut self, name: &str, value: &str) -> Msg {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    /// All values of a header joined with ", ", each trimmed (RFC 9421 section 2.1).
    pub fn header(&self, name: &str) -> Option<String> {
        let vals: Vec<&str> =
            self.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim()).collect();
        if vals.is_empty() {
            None
        } else {
            Some(vals.join(", "))
        }
    }

    /// Value of one covered component (name lowercase, quoted form not included).
    pub fn component(&self, name: &str) -> Result<String> {
        match name {
            "@method" => Ok(self.method.clone()),
            "@authority" => Ok(self.authority.to_ascii_lowercase()),
            "@path" => Ok(if self.path.is_empty() { "/".to_string() } else { self.path.clone() }),
            "@query" => Ok(format!("?{}", self.query.as_deref().unwrap_or(""))),
            n if n.starts_with('@') => Err(bad(format!("unsupported derived component {n}"))),
            n => self.header(n).ok_or_else(|| bad(format!("covered header {n} is missing"))),
        }
    }
}

// ---- Content-Digest -------------------------------------------------------------------------

/// `sha-256=:<base64>:` over `body`.
pub fn content_digest(body: &[u8]) -> String {
    format!("sha-256=:{}:", STANDARD.encode(Sha256::digest(body)))
}

/// Check a `Content-Digest` field value against `body`. Only the `sha-256` member counts; it must
/// be present and equal. Other members are ignored.
pub fn verify_content_digest(header: &str, body: &[u8]) -> Result<()> {
    let want = Sha256::digest(body);
    for member in split_top_level(header) {
        let Some((k, v)) = member.split_once('=') else { continue };
        if k.trim() != "sha-256" {
            continue;
        }
        let v = v.trim();
        let inner = v.strip_prefix(':').and_then(|s| s.strip_suffix(':')).ok_or_else(|| bad("content-digest is malformed"))?;
        let got = STANDARD.decode(inner).map_err(|_| bad("content-digest is not base64"))?;
        return if got.as_slice() == want.as_slice() { Ok(()) } else { Err(bad("content-digest does not match the body")) };
    }
    Err(bad("content-digest has no sha-256 member"))
}

// ---- parameters -----------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParamVal {
    Int(i64),
    Str(String),
    /// Anything else (token, boolean, byte sequence), kept verbatim.
    Raw(String),
}

/// Ordered signature parameters (`created`, `keyid`, ...). Order is part of the signed text.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParamList(pub Vec<(String, ParamVal)>);

impl ParamList {
    pub fn get(&self, key: &str) -> Option<&ParamVal> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
    pub fn int(&self, key: &str) -> Option<i64> {
        match self.get(key) {
            Some(ParamVal::Int(i)) => Some(*i),
            _ => None,
        }
    }
    pub fn str(&self, key: &str) -> Option<&str> {
        match self.get(key) {
            Some(ParamVal::Str(s)) => Some(s),
            _ => None,
        }
    }
    fn serialize(&self) -> String {
        let mut out = String::new();
        for (k, v) in &self.0 {
            out.push(';');
            out.push_str(k);
            match v {
                ParamVal::Int(i) => out.push_str(&format!("={i}")),
                ParamVal::Str(s) => out.push_str(&format!("={}", quote(s))),
                ParamVal::Raw(r) => {
                    if !r.is_empty() {
                        out.push('=');
                        out.push_str(r);
                    }
                }
            }
        }
        out
    }
}

/// The Vault signature parameters, in the order they are serialized.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SigParams {
    pub created: Option<u64>,
    pub expires: Option<u64>,
    pub nonce: Option<String>,
    pub keyid: Option<String>,
    pub alg: Option<String>,
    pub tag: Option<String>,
}

impl SigParams {
    /// The full Vault parameter set: `expires = created + 60`, `alg = ed25519`, `tag = vault/1`.
    pub fn vault(created: u64, nonce: &str, keyid: &str) -> SigParams {
        SigParams {
            created: Some(created),
            expires: Some(created + VALIDITY_SECS),
            nonce: Some(nonce.to_string()),
            keyid: Some(keyid.to_string()),
            alg: Some("ed25519".to_string()),
            tag: Some(TAG.to_string()),
        }
    }

    fn to_list(&self) -> ParamList {
        let mut v = Vec::new();
        if let Some(c) = self.created {
            v.push(("created".to_string(), ParamVal::Int(c as i64)));
        }
        if let Some(e) = self.expires {
            v.push(("expires".to_string(), ParamVal::Int(e as i64)));
        }
        for (k, val) in [("nonce", &self.nonce), ("keyid", &self.keyid), ("alg", &self.alg), ("tag", &self.tag)] {
            if let Some(s) = val {
                v.push((k.to_string(), ParamVal::Str(s.clone())));
            }
        }
        ParamList(v)
    }

    fn from_list(l: &ParamList) -> SigParams {
        SigParams {
            created: l.int("created").and_then(|i| u64::try_from(i).ok()),
            expires: l.int("expires").and_then(|i| u64::try_from(i).ok()),
            nonce: l.str("nonce").map(str::to_string),
            keyid: l.str("keyid").map(str::to_string),
            alg: l.str("alg").map(str::to_string),
            tag: l.str("tag").map(str::to_string),
        }
    }
}

fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// `("a" "b");created=1;keyid="k"`: the `@signature-params` value.
pub fn params_value(components: &[&str], params: &ParamList) -> String {
    let inner: Vec<String> = components.iter().map(|c| quote(c)).collect();
    format!("({}){}", inner.join(" "), params.serialize())
}

/// The signature base: one line per covered component, then `"@signature-params"`.
pub fn signature_base(msg: &Msg, components: &[&str], params: &ParamList) -> Result<String> {
    let mut seen = Vec::new();
    let mut out = String::new();
    for c in components {
        if *c != c.to_ascii_lowercase() {
            return Err(bad(format!("component name {c:?} must be lowercase")));
        }
        if seen.contains(c) {
            return Err(bad(format!("component {c} is covered twice")));
        }
        seen.push(c);
        let value = msg.component(c)?;
        if value.contains(['\n', '\r']) {
            return Err(bad(format!("component {c} contains a line break")));
        }
        out.push_str(&format!("{}: {}\n", quote(c), value));
    }
    out.push_str(&format!("\"@signature-params\": {}", params_value(components, params)));
    Ok(out)
}

// ---- signing --------------------------------------------------------------------------------

/// Header values to attach to a signed request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHeaders {
    /// `Signature-Input` value, e.g. `vault=("@method" ...);created=...`
    pub signature_input: String,
    /// `Signature` value, e.g. `vault=:...:`
    pub signature: String,
}

/// Sign `msg` over `components` with the given parameters under `label`.
pub fn sign_with(msg: &Msg, components: &[&str], params: &ParamList, label: &str, key: &SigningKey) -> Result<SignedHeaders> {
    let base = signature_base(msg, components, params)?;
    let sig = key.sign(base.as_bytes());
    Ok(SignedHeaders {
        signature_input: format!("{label}={}", params_value(components, params)),
        signature: format!("{label}=:{}:", STANDARD.encode(sig.to_bytes())),
    })
}

/// `<signer host>:<kid>` (PROTOCOL section 3).
pub fn keyid_for(host: &str, public: &[u8; 32]) -> String {
    format!("{host}:{}", identity::kid_of(public))
}

/// Split a keyid into `(host, kid)` at the last colon (the host may carry a port).
pub fn split_keyid(keyid: &str) -> Option<(&str, &str)> {
    let (h, k) = keyid.rsplit_once(':')?;
    (!h.is_empty() && k.len() == 16 && k.bytes().all(|b| b.is_ascii_hexdigit())).then_some((h, k))
}

/// The headers a signed Vault request must carry, produced by `sign_vault_request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultHeaders {
    pub content_digest: String,
    pub vault_acting_user: Option<String>,
    pub signed: SignedHeaders,
}

/// Sign a Vault request: `@method @authority @path @query content-digest` plus
/// `vault-acting-user` when given (omit for the handshake and established calls).
#[allow(clippy::too_many_arguments)]
pub fn sign_vault_request(
    key: &SigningKey,
    signer_host: &str,
    method: &str,
    authority: &str,
    path: &str,
    query: Option<&str>,
    body: &[u8],
    acting_user: Option<&str>,
    created: u64,
    nonce: &str,
) -> Result<VaultHeaders> {
    let digest = content_digest(body);
    let mut msg = Msg::new(method, authority, path, query).with_header("content-digest", &digest);
    let mut components: Vec<&str> = BASE_COMPONENTS.to_vec();
    if let Some(u) = acting_user {
        msg = msg.with_header(ACTING_USER, u);
        components.push(ACTING_USER);
    }
    let keyid = keyid_for(signer_host, &key.verifying_key().to_bytes());
    let params = SigParams::vault(created, nonce, &keyid).to_list();
    let signed = sign_with(&msg, &components, &params, LABEL, key)?;
    Ok(VaultHeaders { content_digest: digest, vault_acting_user: acting_user.map(str::to_string), signed })
}

// ---- parsing --------------------------------------------------------------------------------

/// A parsed `Signature-Input` member plus its `Signature` bytes. The parameter text used for
/// the signature base is re-serialized from the parsed form, never taken verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSignature {
    pub label: String,
    pub components: Vec<String>,
    pub param_list: ParamList,
    pub params: SigParams,
    pub signature: Vec<u8>,
}

/// Split a structured-field dictionary or list at top-level commas (outside quotes and parens).
fn split_top_level(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut depth, mut in_q, mut esc, mut start) = (0i32, false, false, 0usize);
    for (i, c) in s.char_indices() {
        if in_q {
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_q = false;
            }
            continue;
        }
        match c {
            '"' => in_q = true,
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                out.push(s[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(s[start..].trim());
    out.retain(|m| !m.is_empty());
    out
}

/// Parse a quoted string starting at `s[0] == '"'`; returns the value and the rest.
fn parse_quoted(s: &str) -> Result<(String, &str)> {
    let mut out = String::new();
    let mut chars = s.char_indices();
    chars.next(); // opening quote
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Ok((out, &s[i + 1..])),
            '\\' => match chars.next() {
                Some((_, e)) if e == '"' || e == '\\' => out.push(e),
                _ => return Err(bad("bad escape in a quoted string")),
            },
            c if (' '..='~').contains(&c) => out.push(c),
            _ => return Err(bad("non-printable character in a quoted string")),
        }
    }
    Err(bad("unterminated quoted string"))
}

fn parse_inner_list(s: &str) -> Result<(Vec<String>, &str)> {
    let mut rest = s.strip_prefix('(').ok_or_else(|| bad("Signature-Input member is not an inner list"))?;
    let mut items = Vec::new();
    loop {
        rest = rest.trim_start_matches(' ');
        if let Some(r) = rest.strip_prefix(')') {
            return Ok((items, r));
        }
        if !rest.starts_with('"') {
            return Err(bad("covered components must be quoted strings"));
        }
        let (v, r) = parse_quoted(rest)?;
        if r.starts_with(';') {
            return Err(bad("component parameters are not supported"));
        }
        if !r.starts_with(' ') && !r.starts_with(')') {
            return Err(bad("malformed component list"));
        }
        items.push(v);
        rest = r;
    }
}

fn parse_params(mut s: &str) -> Result<ParamList> {
    let mut list = Vec::new();
    while !s.is_empty() {
        s = s.strip_prefix(';').ok_or_else(|| bad("malformed signature parameters"))?;
        s = s.trim_start_matches(' ');
        let end = s.find(['=', ';']).unwrap_or(s.len());
        let key = &s[..end];
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-.*".contains(&b)) {
            return Err(bad("bad parameter name"));
        }
        s = &s[end..];
        let val = if let Some(r) = s.strip_prefix('=') {
            if r.starts_with('"') {
                let (v, rest) = parse_quoted(r)?;
                s = rest;
                ParamVal::Str(v)
            } else {
                let end = r.find(';').unwrap_or(r.len());
                let raw = &r[..end];
                s = &r[end..];
                match raw.parse::<i64>() {
                    Ok(i) if raw.bytes().all(|b| b.is_ascii_digit() || b == b'-') => ParamVal::Int(i),
                    _ => ParamVal::Raw(raw.to_string()),
                }
            }
        } else {
            ParamVal::Raw(String::new())
        };
        if list.iter().any(|(k, _): &(String, ParamVal)| k == key) {
            return Err(bad(format!("parameter {key} appears twice")));
        }
        list.push((key.to_string(), val));
    }
    Ok(ParamList(list))
}

/// Parse the `label` member of `Signature-Input` and `Signature`.
pub fn parse(signature_input: &str, signature: &str, label: &str) -> Result<ParsedSignature> {
    let find = |header: &str| -> Result<Option<String>> {
        let mut found = None;
        for m in split_top_level(header) {
            let Some((k, v)) = m.split_once('=') else { return Err(bad("malformed signature header")) };
            if k.trim() == label {
                if found.is_some() {
                    return Err(bad("signature label appears twice"));
                }
                found = Some(v.trim().to_string());
            }
        }
        Ok(found)
    };
    let input = find(signature_input)?.ok_or_else(|| bad(format!("no {label} member in Signature-Input")))?;
    let sig = find(signature)?.ok_or_else(|| bad(format!("no {label} member in Signature")))?;
    let (components, rest) = parse_inner_list(&input)?;
    let param_list = parse_params(rest)?;
    let b64 = sig.strip_prefix(':').and_then(|s| s.strip_suffix(':')).ok_or_else(|| bad("Signature member is not a byte sequence"))?;
    let signature = STANDARD.decode(b64).map_err(|_| bad("Signature is not base64"))?;
    let params = SigParams::from_list(&param_list);
    Ok(ParsedSignature { label: label.to_string(), components, param_list, params, signature })
}

// ---- verification ---------------------------------------------------------------------------

/// Verify the signature over `msg` for the parsed member. Does not check timing, nonce or body.
pub fn verify(msg: &Msg, parsed: &ParsedSignature, key: &VerifyingKey) -> Result<()> {
    let comps: Vec<&str> = parsed.components.iter().map(String::as_str).collect();
    let base = signature_base(msg, &comps, &parsed.param_list)?;
    let sig_bytes: [u8; 64] = parsed.signature.as_slice().try_into().map_err(|_| bad("signature has the wrong length"))?;
    key.verify_strict(base.as_bytes(), &Signature::from_bytes(&sig_bytes)).map_err(|_| bad("signature does not verify"))
}

/// Vault profile of a parsed signature (PROTOCOL section 3): exact component list, `alg`, `tag`,
/// and the parameters a verifier needs. `acting_user_required` is true on folder operations,
/// false on handshake and established calls.
pub fn validate_vault(parsed: &ParsedSignature, acting_user_required: bool) -> Result<()> {
    let mut want: Vec<&str> = BASE_COMPONENTS.to_vec();
    if acting_user_required {
        want.push(ACTING_USER);
    }
    let got: Vec<&str> = parsed.components.iter().map(String::as_str).collect();
    if got != want {
        return Err(bad(format!("covered components must be exactly: {}", want.join(" "))));
    }
    let p = &parsed.params;
    if p.alg.as_deref() != Some("ed25519") {
        return Err(bad("alg must be ed25519"));
    }
    if p.tag.as_deref() != Some(TAG) {
        return Err(bad("tag must be vault/1"));
    }
    let (Some(created), Some(expires)) = (p.created, p.expires) else {
        return Err(bad("created and expires are required"));
    };
    if expires <= created || expires - created > VALIDITY_SECS {
        return Err(bad("expires must be within 60 seconds after created"));
    }
    if p.nonce.as_deref().map_or(true, str::is_empty) {
        return Err(bad("nonce is required"));
    }
    match p.keyid.as_deref().and_then(split_keyid) {
        Some(_) => Ok(()),
        None => Err(bad("keyid must be <host>:<kid>")),
    }
}

/// Full signature check of a Vault request: signature first, then the body digest (PROTOCOL
/// section 3 steps 3 and 4). `body` is the exact request body.
pub fn verify_request(msg: &Msg, body: &[u8], parsed: &ParsedSignature, key: &VerifyingKey) -> Result<()> {
    verify(msg, parsed, key)?;
    let digest = msg.header("content-digest").ok_or_else(|| bad("content-digest header is missing"))?;
    verify_content_digest(&digest, body)
}
