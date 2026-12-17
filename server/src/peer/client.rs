//! Federation: outbound client for signed peer calls (PROTOCOL sections 3, 6 and 7).
//!
//! - Every call is `POST <base>/v1/peer/op/<op>` with an RFC 9421 signature that covers the acting
//!   user (`name@<this server>`; a server may only act for its own users).
//! - Timeouts: 3 s per peer, 5 s for a whole fan-out (`call_many`).
//! - https is required. Plain http is allowed only for loopback hosts and only when
//!   `peer.allow_http_loopback` is set (PROTOCOL 16.5); anything else is refused before any
//!   connection is made (`invalid_peer_url`).
//! - Transport failures are `peer_unreachable` with `cause` in `timeout | dns | tls | refused`.
//!   `outcome` says what the caller may assume: `not_applied` for reads and for failures before
//!   the request could be sent (connect, DNS, TLS), `unknown` for a write (or share) that may
//!   have reached the owner (timeout, or a connection that broke after sending).
//! - An error answer from the owner comes back as the same typed error (code, details, outcome,
//!   retryable) with `peer` set. A peer error is never turned into success.

use std::{sync::Arc, time::Duration};

use axum::body::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use serde_json::{json, Value};
use tokio::{task::JoinSet, time::Instant};

use crate::{
    config,
    error::{Kind, Result, VaultError},
    peer::{
        identity::Identity,
        limits::OpClass,
        sig,
    },
    util,
};

/// Time one peer gets for one call (connect, send, answer).
pub const PER_PEER_TIMEOUT: Duration = Duration::from_secs(3);
/// Time a whole fan-out gets.
pub const BUDGET: Duration = Duration::from_secs(5);
/// The `cause` values of `peer_unreachable`.
pub const CAUSES: &[&str] = &["timeout", "dns", "tls", "refused"];
/// Largest answer accepted from a peer for operations with no smaller cap (SR5 #11).
const MAX_RESPONSE: usize = 4 * 1024 * 1024;
/// Largest answer for `list` and `search`: a page of entries or hits, never note bodies.
const MAX_RESPONSE_LISTING: usize = 1024 * 1024;
/// Largest answer accepted by the admin CLI client (`Http::new`), e.g. an audit page.
const MAX_RESPONSE_ADMIN: usize = 16 * 1024 * 1024;

type Connector = hyper_util::client::legacy::connect::HttpConnector<PolicyResolver>;
type PlainClient = hyper_util::client::legacy::Client<Connector, Full<Bytes>>;
type TlsClient = hyper_util::client::legacy::Client<hyper_rustls::HttpsConnector<Connector>, Full<Bytes>>;

// ---- address policy (SR5 #8: SSRF) -----------------------------------------------------------------

/// May a connection to `ip` be made? Refused: unspecified, multicast, broadcast, private,
/// link-local (this includes the cloud metadata address 169.254.169.254), shared (CGNAT),
/// documentation and benchmark ranges, IPv6 unique-local, and loopback unless `allow_loopback`.
/// IPv4-mapped and NAT64 IPv6 addresses are judged by the IPv4 address inside.
pub fn ip_allowed(ip: std::net::IpAddr, allow_loopback: bool) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(a) => {
            if a.is_loopback() {
                return allow_loopback;
            }
            let o = a.octets();
            !(a.is_unspecified()
                || a.is_private()
                || a.is_link_local()
                || a.is_broadcast()
                || a.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 192 && o[1] == 0 && o[2] == 2)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)
                || o[0] >= 240)
        }
        IpAddr::V6(a) => {
            if a.is_loopback() {
                return allow_loopback;
            }
            let seg = a.segments();
            if let Some(v4) = a.to_ipv4_mapped() {
                return ip_allowed(IpAddr::V4(v4), allow_loopback);
            }
            // 64:ff9b::/96 (NAT64): the last 32 bits are the IPv4 address.
            if seg[0] == 0x64 && seg[1] == 0xff9b && seg[2..6].iter().all(|x| *x == 0) {
                let v4 = std::net::Ipv4Addr::new((seg[6] >> 8) as u8, seg[6] as u8, (seg[7] >> 8) as u8, seg[7] as u8);
                return ip_allowed(IpAddr::V4(v4), allow_loopback);
            }
            // 6to4 (2002::/16): the IPv4 address sits in bits 16 to 48 (review L7).
            if seg[0] == 0x2002 {
                let v4 = std::net::Ipv4Addr::new((seg[1] >> 8) as u8, seg[1] as u8, (seg[2] >> 8) as u8, seg[2] as u8);
                return ip_allowed(IpAddr::V4(v4), allow_loopback);
            }
            // IPv4-compatible `::a.b.c.d` (deprecated): judged by the IPv4 address inside.
            if seg[..6].iter().all(|x| *x == 0) && !a.is_unspecified() {
                let v4 = std::net::Ipv4Addr::new((seg[6] >> 8) as u8, seg[6] as u8, (seg[7] >> 8) as u8, seg[7] as u8);
                return ip_allowed(IpAddr::V4(v4), allow_loopback);
            }
            // Teredo (2001::/32) tunnels to an address we cannot judge.
            if seg[0] == 0x2001 && seg[1] == 0 {
                return false;
            }
            !(a.is_unspecified()
                || a.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
                || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 link local
                || (seg[0] == 0x2001 && seg[1] == 0x0db8)) // documentation
        }
    }
}

/// Split `host[:port]` of a peer name or URL authority. IPv6 literals use brackets.
fn split_host_port(authority: &str) -> (&str, Option<&str>) {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((h, tail)) = rest.split_once(']') {
            return (h, tail.strip_prefix(':'));
        }
    }
    match authority.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !h.contains(':') => (h, Some(p)),
        _ => (authority, None),
    }
}

/// The address policy applied to the NAME of a peer (the part before any port): an IP literal
/// must be an allowed address, `localhost` names need `allow_loopback`, and a name whose last
/// label is numeric (`1.2.3`, `0x7f.1`) is refused because resolvers read it as an address.
/// Names that resolve to a blocked address are caught again at connect time (`PolicyResolver`).
pub fn check_peer_target(name: &str, allow_loopback: bool) -> Result<()> {
    let refuse = |why: &str| {
        Err(VaultError::bad_request(format!("peer {name:?} is not allowed: {why}")).with_details(json!({ "reason": "peer_address_not_allowed" })))
    };
    let (host, _) = split_host_port(name);
    let host = host.trim_end_matches('.');
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return if ip_allowed(ip, allow_loopback) { Ok(()) } else { refuse("loopback, private, link-local and metadata addresses are refused") };
    }
    if host.eq_ignore_ascii_case("localhost") || host.to_ascii_lowercase().ends_with(".localhost") {
        return if allow_loopback { Ok(()) } else { refuse("localhost is refused") };
    }
    let last = host.rsplit('.').next().unwrap_or("");
    if last.is_empty() || last.bytes().all(|b| b.is_ascii_digit()) || last.starts_with("0x") {
        return refuse("not a DNS name");
    }
    Ok(())
}

/// DNS resolver of the peer client. It resolves once per connection and returns only the
/// addresses `ip_allowed` accepts, so the connection goes to an address that passed the check
/// (no second lookup between check and connect: no rebinding window). With no policy
/// (`Http::new`, the admin CLI talking to its own server) every address is accepted.
#[derive(Clone)]
pub struct PolicyResolver {
    /// `Some(allow_loopback)` applies the policy.
    policy: Option<bool>,
}

impl tower::Service<hyper_util::client::legacy::connect::dns::Name> for PolicyResolver {
    type Response = std::vec::IntoIter<std::net::SocketAddr>;
    type Error = std::io::Error;
    type Future = std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: hyper_util::client::legacy::connect::dns::Name) -> Self::Future {
        let policy = self.policy;
        Box::pin(async move {
            let found: Vec<std::net::SocketAddr> = tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            let kept: Vec<std::net::SocketAddr> = match policy {
                None => found,
                Some(allow_loopback) => found.into_iter().filter(|a| ip_allowed(a.ip(), allow_loopback)).collect(),
            };
            if kept.is_empty() {
                // Same wording as an unknown name, so the `cause` is `dns` and no oracle for
                // internal addresses is created.
                return Err(std::io::Error::other("dns error: no usable address"));
            }
            Ok(kept.into_iter())
        })
    }
}

/// A request ready to send: what `PeerClient::build_request` produces.
#[derive(Debug, Clone)]
pub struct SignedRequest {
    pub url: String,
    /// `host[:port]` of the peer, as signed in `@authority`.
    pub authority: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// One entry of a fan-out.
#[derive(Debug, Clone)]
pub struct PeerCall {
    /// The peer's server name (`host[:port]`).
    pub peer: String,
    pub op: String,
    /// `name@<this server>`.
    pub acting_user: String,
    pub body: Value,
}

/// The access messages of PROTOCOL section 17.
pub const ACCESS_KINDS: &[&str] = &["request", "status", "withdraw", "release", "answer", "revoked"];

pub struct PeerClient {
    identity: Identity,
    my_host: String,
    allow_http_loopback: bool,
    per_peer: Duration,
    budget: Duration,
    http: Http,
}

/// The one small HTTP client of the peer code: plain http (loopback only, decided by callers)
/// and https over rustls. It maps transport failures to `peer_unreachable` with a `cause`. The
/// signed-op client, the pairing calls and the admin CLI all go through it.
pub struct Http {
    plain: PlainClient,
    tls: TlsClient,
    max_response: usize,
}

impl Http {
    /// Client for the admin CLI (it talks to its own server, any address). No address policy.
    pub fn new(connect_timeout: Duration) -> Http {
        let (plain, tls) = build_clients(default_tls_config(), connect_timeout, None);
        Http { plain, tls, max_response: MAX_RESPONSE_ADMIN }
    }

    /// Client for talking to peers: connections only go to addresses `ip_allowed` accepts
    /// (loopback only when `allow_loopback`), resolved once per connection.
    pub fn for_peers(connect_timeout: Duration, allow_loopback: bool) -> Http {
        Http::for_peers_with_tls(default_tls_config(), connect_timeout, allow_loopback)
    }

    pub fn for_peers_with_tls(cfg: rustls::ClientConfig, connect_timeout: Duration, allow_loopback: bool) -> Http {
        let (plain, tls) = build_clients(cfg, connect_timeout, Some(allow_loopback));
        Http { plain, tls, max_response: MAX_RESPONSE }
    }

    /// No address policy, custom TLS (tests).
    pub fn with_tls_config(cfg: rustls::ClientConfig, connect_timeout: Duration) -> Http {
        let (plain, tls) = build_clients(cfg, connect_timeout, None);
        Http { plain, tls, max_response: MAX_RESPONSE_ADMIN }
    }

    /// One request, no overall timeout (the connect timeout of the clients still applies).
    /// `peer` names the other side in errors; `may_change` says whether the request could change
    /// state there (it decides `outcome` after the request was sent). Returns status and body.
    pub async fn exchange(&self, method: &str, url: &str, headers: &[(String, String)], body: Vec<u8>, peer: &str, may_change: bool) -> Result<(u16, Bytes)> {
        self.exchange_limit(method, url, headers, body, peer, may_change, self.max_response).await
    }

    /// `exchange` with an explicit cap on the answer size (an answer over the cap is dropped
    /// while it streams in, not buffered whole).
    #[allow(clippy::too_many_arguments)]
    pub async fn exchange_limit(&self, method: &str, url: &str, headers: &[(String, String)], body: Vec<u8>, peer: &str, may_change: bool, max_response: usize) -> Result<(u16, Bytes)> {
        let mut rb = hyper::Request::builder().method(method).uri(url);
        for (k, v) in headers {
            rb = rb.header(k.as_str(), v.as_str());
        }
        let hreq = rb.body(Full::new(Bytes::from(body))).map_err(|_| invalid_url("peer URL is not valid").with_peer(peer))?;
        let resp = if url.starts_with("https://") { self.tls.request(hreq).await } else { self.plain.request(hreq).await };
        let resp = match resp {
            Ok(r) => r,
            Err(e) => {
                // A connect failure (refused, DNS, TLS handshake) happened before anything was sent.
                let sent = !e.is_connect();
                let outcome = if may_change && sent { "unknown" } else { "not_applied" };
                return Err(unreachable_error(peer, classify_error(&e), outcome));
            }
        };
        let status = resp.status().as_u16();
        let outcome_after_send = if may_change { "unknown" } else { "not_applied" };
        match Limited::new(resp.into_body(), max_response).collect().await {
            Ok(b) => Ok((status, b.to_bytes())),
            Err(e) => Err(unreachable_error(peer, classify_error(e.as_ref()), outcome_after_send)),
        }
    }

    /// `exchange_limit` bounded by `timeout`.
    #[allow(clippy::too_many_arguments)]
    pub async fn request_limit(&self, method: &str, url: &str, headers: &[(String, String)], body: Vec<u8>, peer: &str, may_change: bool, max_response: usize, timeout: Duration) -> Result<(u16, Bytes)> {
        match tokio::time::timeout(timeout, self.exchange_limit(method, url, headers, body, peer, may_change, max_response)).await {
            Ok(r) => r,
            Err(_) => Err(timeout_error(peer, may_change)),
        }
    }

    /// `exchange` bounded by `timeout` (a miss is `peer_unreachable`, cause `timeout`).
    pub async fn request(&self, method: &str, url: &str, headers: &[(String, String)], body: Vec<u8>, peer: &str, may_change: bool, timeout: Duration) -> Result<(u16, Bytes)> {
        match tokio::time::timeout(timeout, self.exchange(method, url, headers, body, peer, may_change)).await {
            Ok(r) => r,
            Err(_) => Err(timeout_error(peer, may_change)),
        }
    }
}

#[allow(deprecated)]
fn default_tls_config() -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    tls_config_with_roots(roots)
}

/// A rustls client config over `roots` (ring provider). For tests with a self-signed peer.
#[allow(deprecated)]
pub fn tls_config_with_roots(roots: rustls::RootCertStore) -> rustls::ClientConfig {
    rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

fn build_clients(cfg: rustls::ClientConfig, connect_timeout: Duration, policy: Option<bool>) -> (PlainClient, TlsClient) {
    let exec = hyper_util::rt::TokioExecutor::new;
    let mut http = Connector::new_with_resolver(PolicyResolver { policy });
    http.enforce_http(false);
    http.set_connect_timeout(Some(connect_timeout));
    let https = hyper_rustls::HttpsConnectorBuilder::new().with_tls_config(cfg).https_only().enable_http1().wrap_connector(http.clone());
    let tls = hyper_util::client::legacy::Client::builder(exec()).build(https);
    let mut plain_conn = http;
    plain_conn.enforce_http(true);
    let plain = hyper_util::client::legacy::Client::builder(exec()).build(plain_conn);
    (plain, tls)
}

fn invalid_url(msg: impl Into<String>) -> VaultError {
    VaultError::bad_request(msg).with_details(json!({ "reason": "invalid_peer_url" }))
}

impl PeerClient {
    /// `my_host` is this server's name as peers know it (the host in `keyid` and in acting users).
    pub fn new(identity: Identity, my_host: &str, allow_http_loopback: bool) -> PeerClient {
        PeerClient { identity, my_host: my_host.to_string(), allow_http_loopback, per_peer: PER_PEER_TIMEOUT, budget: BUDGET, http: Http::for_peers(PER_PEER_TIMEOUT, allow_http_loopback) }
    }

    /// Use another TLS configuration (tests trust a self-signed certificate this way).
    pub fn with_tls_config(mut self, cfg: rustls::ClientConfig) -> PeerClient {
        self.http = Http::for_peers_with_tls(cfg, self.per_peer, self.allow_http_loopback);
        self
    }

    /// Shorter timeouts for tests. The defaults are `PER_PEER_TIMEOUT` and `BUDGET`.
    pub fn with_timeouts(mut self, per_peer: Duration, budget: Duration) -> PeerClient {
        self.per_peer = per_peer;
        self.budget = budget;
        self
    }

    pub fn my_host(&self) -> &str {
        &self.my_host
    }

    /// `https://<peer>`, or `http://<peer>` for a loopback peer when the flag allows it.
    pub fn base_url(&self, peer: &str) -> String {
        let name = peer.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map_or(peer, |(h, _)| h);
        if self.allow_http_loopback && config::is_loopback_host(name) {
            format!("http://{peer}")
        } else {
            format!("https://{peer}")
        }
    }

    /// Refuse a peer URL that may not be used: not http(s), or http without the loopback rule.
    pub fn check_url(&self, url: &str) -> Result<String> {
        let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")).ok_or_else(|| invalid_url("peer URL must start with https://"))?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return Err(invalid_url("peer URL has no valid host"));
        }
        if url.starts_with("http://") {
            if !self.allow_http_loopback {
                return Err(invalid_url("plain http peer URLs need peer.allow_http_loopback = true (and a loopback host)").with_peer(authority));
            }
            config::check_http_loopback(true, url).map_err(|e| invalid_url(e.message).with_peer(authority))?;
        }
        // SR5 #8: no IP literals or names that are internal addresses (loopback only with the flag).
        check_peer_target(authority, self.allow_http_loopback).map_err(|e| e.with_peer(authority))?;
        Ok(authority.to_string())
    }

    /// Build and sign a request for `op` against `base_url` (no network). The acting user must be
    /// one of this server's own users.
    pub fn build_request(&self, base_url: &str, op: &str, acting_user: &str, body: &Value) -> Result<SignedRequest> {
        OpClass::of_op(op)?;
        let authority = self.check_url(base_url)?;
        match acting_user.rsplit_once('@') {
            Some((n, h)) if !n.is_empty() && h == self.my_host => {}
            _ => return Err(VaultError::bad_request(format!("acting user must be name@{}", self.my_host)).with_peer(&authority)),
        }
        let raw = serde_json::to_vec(body).map_err(|_| VaultError::bad_request("request body is not serializable"))?;
        let path = format!("/v1/peer/op/{op}");
        let nonce = util::b64url(&util::random_bytes::<16>());
        let h = sig::sign_vault_request(
            self.identity.signing_key(),
            &self.my_host,
            "POST",
            &authority,
            &path,
            None,
            &raw,
            Some(acting_user),
            util::now_secs(),
            &nonce,
        )?;
        let headers = vec![
            ("content-type".to_string(), "application/json".to_string()),
            ("content-digest".to_string(), h.content_digest),
            (sig::ACTING_USER.to_string(), acting_user.to_string()),
            ("signature-input".to_string(), h.signed.signature_input),
            ("signature".to_string(), h.signed.signature),
        ];
        Ok(SignedRequest { url: format!("{}{}", base_url.trim_end_matches('/'), path), authority, headers, body: raw })
    }

    /// Build and sign an access message (`/v1/peer/access/<kind>`, PROTOCOL section 17). `request`,
    /// `status`, `withdraw` and `release` carry `acting_user` (`name@<this server>`); `answer` and
    /// `revoked` (S2 to S1) are signed by the server alone (`None`).
    pub fn build_access_request(&self, base_url: &str, kind: &str, acting_user: Option<&str>, body: &Value) -> Result<SignedRequest> {
        if !ACCESS_KINDS.contains(&kind) {
            return Err(VaultError::bad_request(format!("unknown access message {kind:?}; valid options: {}", ACCESS_KINDS.join(", "))));
        }
        let authority = self.check_url(base_url)?;
        match (acting_user, kind) {
            (Some(u), "request" | "status" | "withdraw" | "release") => match u.rsplit_once('@') {
                Some((n, h)) if !n.is_empty() && h == self.my_host => {}
                _ => return Err(VaultError::bad_request(format!("acting user must be name@{}", self.my_host)).with_peer(&authority)),
            },
            (None, "answer" | "revoked") => {}
            _ => return Err(VaultError::bad_request("this access message needs (request, status, withdraw, release) or must not carry (answer, revoked) an acting user").with_peer(&authority)),
        }
        let raw = serde_json::to_vec(body).map_err(|_| VaultError::bad_request("request body is not serializable"))?;
        let path = format!("/v1/peer/access/{kind}");
        let nonce = util::b64url(&util::random_bytes::<16>());
        let h = sig::sign_vault_request(self.identity.signing_key(), &self.my_host, "POST", &authority, &path, None, &raw, acting_user, util::now_secs(), &nonce)?;
        let mut headers = vec![
            ("content-type".to_string(), "application/json".to_string()),
            ("content-digest".to_string(), h.content_digest),
        ];
        if let Some(u) = acting_user {
            headers.push((sig::ACTING_USER.to_string(), u.to_string()));
        }
        headers.push(("signature-input".to_string(), h.signed.signature_input));
        headers.push(("signature".to_string(), h.signed.signature));
        Ok(SignedRequest { url: format!("{}{}", base_url.trim_end_matches('/'), path), authority, headers, body: raw })
    }

    /// Send an access message to `peer` (a server name) and return its JSON answer or a typed error.
    pub async fn access_call(&self, peer: &str, kind: &str, acting_user: Option<&str>, body: &Value) -> Result<Value> {
        self.access_call_url(&self.base_url(peer), kind, acting_user, body).await
    }

    /// Like `access_call` with an explicit base URL.
    pub async fn access_call_url(&self, base_url: &str, kind: &str, acting_user: Option<&str>, body: &Value) -> Result<Value> {
        let req = self.build_access_request(base_url, kind, acting_user, body)?;
        let may_change = kind != "status";
        let peer = req.authority.clone();
        match tokio::time::timeout(self.per_peer, self.send(&req, may_change, MAX_RESPONSE)).await {
            Ok(r) => r,
            Err(_) => Err(timeout_error(&peer, may_change)),
        }
    }

    /// Call `op` on `peer` (a server name). The result is the owner's JSON answer, or a typed error.
    pub async fn call(&self, peer: &str, op: &str, acting_user: &str, body: &Value) -> Result<Value> {
        self.call_url(&self.base_url(peer), op, acting_user, body).await
    }

    /// Like `call` with an explicit base URL (`https://host[:port]`).
    pub async fn call_url(&self, base_url: &str, op: &str, acting_user: &str, body: &Value) -> Result<Value> {
        let class = OpClass::of_op(op)?;
        let req = self.build_request(base_url, op, acting_user, body)?;
        let may_change = matches!(class, OpClass::Write | OpClass::Share);
        let peer = req.authority.clone();
        let cap = if matches!(op, "list" | "search") { MAX_RESPONSE_LISTING } else { MAX_RESPONSE };
        match tokio::time::timeout(self.per_peer, self.send(&req, may_change, cap)).await {
            Ok(r) => r,
            Err(_) => Err(timeout_error(&peer, may_change)),
        }
    }

    /// Run several calls in parallel. Each peer gets `per_peer`, the whole set `budget`; calls that
    /// have not finished by then fail with cause `timeout`. Results are in input order.
    pub async fn call_many(self: &Arc<Self>, calls: Vec<PeerCall>) -> Vec<Result<Value>> {
        let deadline = Instant::now() + self.budget;
        let n = calls.len();
        let meta: Vec<(String, bool)> = calls
            .iter()
            .map(|c| (c.peer.clone(), OpClass::of_op(&c.op).map(|k| matches!(k, OpClass::Write | OpClass::Share)).unwrap_or(false)))
            .collect();
        let mut set = JoinSet::new();
        for (i, c) in calls.into_iter().enumerate() {
            let me = Arc::clone(self);
            set.spawn(async move { (i, me.call(&c.peer, &c.op, &c.acting_user, &c.body).await) });
        }
        let mut out: Vec<Option<Result<Value>>> = (0..n).map(|_| None).collect();
        while let Ok(Some(joined)) = tokio::time::timeout_at(deadline, set.join_next()).await {
            if let Ok((i, r)) = joined {
                out[i] = Some(r);
            }
        }
        set.abort_all();
        out.into_iter()
            .enumerate()
            .map(|(i, r)| r.unwrap_or_else(|| Err(timeout_error(&meta[i].0, meta[i].1))))
            .collect()
    }

    async fn send(&self, req: &SignedRequest, may_change: bool, cap: usize) -> Result<Value> {
        let peer = req.authority.as_str();
        let (status, bytes) = self.http.exchange_limit("POST", &req.url, &req.headers, req.body.clone(), peer, may_change, cap).await?;
        if (200..300).contains(&status) {
            let outcome_after_send = if may_change { "unknown" } else { "not_applied" };
            return serde_json::from_slice(&bytes).map_err(|_| {
                VaultError::internal("peer answered with something that is not JSON").with_peer(peer).with_outcome(outcome_after_send)
            });
        }
        Err(remote_error(peer, status, &bytes))
    }

    /// POST pre-signed headers to `<base_url><path>` (pairing calls: handshake and established,
    /// which carry no acting user). Returns the status and raw body; a non-2xx answer is for the
    /// caller to turn into an error with `remote_error`. The URL rules of `check_url` apply.
    pub async fn post_signed(&self, base_url: &str, path: &str, headers: &[(String, String)], body: Vec<u8>) -> Result<(u16, Vec<u8>)> {
        let authority = self.check_url(base_url)?;
        let mut h = vec![("content-type".to_string(), "application/json".to_string())];
        h.extend(headers.iter().cloned());
        let url = format!("{}{}", base_url.trim_end_matches('/'), path);
        let (status, bytes) = self.http.request("POST", &url, &h, body, &authority, false, self.per_peer).await?;
        Ok((status, bytes.to_vec()))
    }
}

// ---- `/.well-known/vault` fetch (introduction, ACCESS-REQUESTS.md 6.2 step 4) -----------------------

/// Time one discovery fetch gets (connect, send, answer).
pub const WELL_KNOWN_TIMEOUT: Duration = Duration::from_secs(5);
/// Largest discovery document accepted; a bigger answer is dropped while it streams in.
pub const WELL_KNOWN_MAX: usize = 8 * 1024;

/// What `GET /.well-known/vault` says about a server: the name it claims and its public key
/// (base64url raw Ed25519).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WellKnown {
    pub server: String,
    pub public: String,
}

/// Fetch and parse `https://<host>/.well-known/vault`, SSRF-safe: the name goes through
/// `check_peer_target`, the connection only to an address `ip_allowed` accepts (resolved once,
/// by the `PolicyResolver`), HTTPS only (plain http for a loopback host when `allow_loopback`),
/// no redirect is followed (a 3xx is a refusal), 5 s, 8 KiB. A non-200 answer, a document that
/// is not the Vault discovery shape, or a transport failure is an error.
pub async fn fetch_well_known(host: &str, allow_loopback: bool) -> Result<WellKnown> {
    check_peer_target(host, allow_loopback)?;
    let http = Http::for_peers(WELL_KNOWN_TIMEOUT, allow_loopback);
    fetch_well_known_with(&http, host, allow_loopback).await
}

/// `fetch_well_known` over a given client (tests trust a self-signed certificate this way).
pub async fn fetch_well_known_with(http: &Http, host: &str, allow_loopback: bool) -> Result<WellKnown> {
    check_peer_target(host, allow_loopback)?;
    let name = host.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map_or(host, |(h, _)| h);
    let scheme = if allow_loopback && config::is_loopback_host(name) { "http" } else { "https" };
    let url = format!("{scheme}://{host}/.well-known/vault");
    let headers = vec![("accept".to_string(), "application/json".to_string())];
    let (status, bytes) = http.request_limit("GET", &url, &headers, Vec::new(), host, false, WELL_KNOWN_MAX, WELL_KNOWN_TIMEOUT).await?;
    let bad = |why: &str| VaultError::forbidden(format!("the discovery document of {host} is not usable: {why}")).with_peer(host).with_details(json!({ "reason": "well_known_unusable" }));
    if status != 200 {
        return Err(bad("it did not answer 200"));
    }
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| bad("not JSON"))?;
    if v.get("protocol").and_then(Value::as_str) != Some("vault/1") {
        return Err(bad("not vault/1"));
    }
    let server = v.get("server").and_then(Value::as_str).ok_or_else(|| bad("no server name"))?.to_string();
    let public = v.get("key").and_then(|k| k.get("public")).and_then(Value::as_str).ok_or_else(|| bad("no public key"))?.to_string();
    Ok(WellKnown { server, public })
}

fn timeout_error(peer: &str, may_change: bool) -> VaultError {
    unreachable_error(peer, "timeout", if may_change { "unknown" } else { "not_applied" })
}

fn unreachable_error(peer: &str, cause: &str, outcome: &'static str) -> VaultError {
    debug_assert!(CAUSES.contains(&cause));
    let what = match cause {
        "timeout" => "did not answer in time",
        "dns" => "could not be found (DNS)",
        "tls" => "failed the TLS check",
        _ => "refused or dropped the connection",
    };
    VaultError::peer_unreachable(peer, cause, format!("peer {peer} {what}")).with_outcome(outcome)
}

/// Map a transport error to `timeout | dns | tls | refused`. A connection that breaks after
/// connecting (reset, closed before an answer) is `refused`: the protocol's four causes have no
/// separate name for it.
pub fn classify_error(e: &(dyn std::error::Error + 'static)) -> &'static str {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = cur {
        if let Some(io) = err.downcast_ref::<std::io::Error>() {
            match io.kind() {
                std::io::ErrorKind::ConnectionRefused => return "refused",
                std::io::ErrorKind::TimedOut => return "timeout",
                _ => {}
            }
            if let Some(inner) = io.get_ref() {
                if inner.downcast_ref::<rustls::Error>().is_some() {
                    return "tls";
                }
            }
        }
        if err.downcast_ref::<rustls::Error>().is_some() {
            return "tls";
        }
        let text = err.to_string().to_ascii_lowercase();
        if text.contains("timed out") || text.contains("deadline has elapsed") {
            return "timeout";
        }
        if text.contains("dns error") || text.contains("lookup address") || text.contains("name or service not known") {
            return "dns";
        }
        if text.contains("certificate") || text.contains("tls") || text.contains("handshake") || text.contains("invalid peer") {
            return "tls";
        }
        cur = err.source();
    }
    "refused"
}

fn static_outcome(s: &str) -> Option<&'static str> {
    match s {
        "applied" => Some("applied"),
        "not_applied" => Some("not_applied"),
        "unknown" => Some("unknown"),
        _ => None,
    }
}

/// Rebuild the owner's typed error from its answer, with `peer` set. Both wire shapes are read
/// (flat `{"error":code,"message":..}` and nested `{"error":{code,message,retryable,outcome,details}}`).
pub fn remote_error(peer: &str, status: u16, body: &[u8]) -> VaultError {
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let s = |x: &Value, k: &str| x.get(k).and_then(Value::as_str).map(str::to_string);
    let (code, message, details, outcome, retryable) = match v.get("error") {
        Some(Value::String(c)) => (c.clone(), s(&v, "message").unwrap_or_default(), None, None, None),
        Some(o @ Value::Object(_)) => (
            s(o, "code").unwrap_or_default(),
            s(o, "message").unwrap_or_default(),
            o.get("details").cloned(),
            s(o, "outcome").and_then(|x| static_outcome(&x)),
            o.get("retryable").and_then(Value::as_bool),
        ),
        _ => (String::new(), String::new(), None, None, None),
    };
    let kind = match code.as_str() {
        "unauthorized" => Kind::Unauthorized,
        "forbidden" => Kind::Forbidden,
        "not_found" => Kind::NotFound,
        "conflict" => Kind::Conflict,
        "bad_request" | "invalid" => Kind::BadRequest,
        "too_large" => Kind::TooLarge,
        "bad_signature" => Kind::BadSignature,
        "key_mismatch" => Kind::KeyMismatch,
        "expired" => Kind::Expired,
        "replayed" => Kind::Replayed,
        "rate_limited" => Kind::RateLimited,
        "overloaded" => Kind::Overloaded,
        "peer_unreachable" => Kind::PeerUnreachable,
        _ => Kind::Internal,
    };
    let message = if message.is_empty() { format!("peer answered HTTP {status}") } else { message };
    let mut e = VaultError::new(kind, message).with_peer(peer);
    if let Some(d) = details {
        e = e.with_details(d);
    }
    if let Some(o) = outcome {
        e = e.with_outcome(o);
    }
    if let Some(r) = retryable {
        e = e.with_retryable(r);
    }
    e
}
