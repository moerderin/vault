//! Human login: argon2id password hashes, server-side sessions, CSRF, and login rate limits.
//!
//! - `POST /login` accepts a form (`username`, `password`, `csrf`, optional `next`) or JSON
//!   (`username`, `password`). Form posts need the CSRF cookie and matching `csrf` field.
//!   JSON posts are not form-submittable cross-site without a CORS preflight, so they skip CSRF.
//! - Every successful login gets a new random session id (no fixation): any session cookie the
//!   request carried is dropped first. Only sha256(id) is stored.
//! - Session cookie: `shelf_session`, HttpOnly, SameSite=Lax, Max-Age 14 days, Secure when
//!   `X-Forwarded-Proto: https`.
//! - Rate limits (in memory, sliding 15 min): 5 failed attempts per user name and 20 per client
//!   IP. A blocked attempt gets 429 and is not checked against the password.

use std::sync::Arc;

use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::{
    body::Bytes,
    extract::{Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::json;

use crate::{
    audit,
    config::{ct_eq, sha256_hex},
    error::{Result, ShelfError},
    http::{AppState, Peer, Session},
    util::{b64url, cookie_value, is_https, now_secs, random_bytes, rfc3339},
    view,
};

pub const SESSION_COOKIE: &str = "shelf_session";
pub const CSRF_COOKIE: &str = "shelf_csrf";
pub const SESSION_TTL: u64 = 14 * 86_400;
pub const WINDOW: u64 = 900;
pub const USER_MAX_FAILURES: usize = 5;
pub const IP_MAX_FAILURES: usize = 20;
pub const MIN_PASSWORD_LEN: usize = 8;

/// Argon2id hash (default parameters) with a fresh 16-byte salt, as a PHC string.
pub fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::encode_b64(&random_bytes::<16>())
        .map_err(|e| ShelfError::internal(format!("salt: {e}")))?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| ShelfError::internal(format!("hash: {e}")))
}

pub fn verify_password(hash: &str, password: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok(),
        Err(_) => false,
    }
}

#[derive(Deserialize, Default)]
pub struct LoginIn {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub csrf: String,
    #[serde(default)]
    pub next: String,
}

#[derive(Deserialize, Default)]
pub struct NextQuery {
    #[serde(default)]
    pub next: String,
}

/// Only same-site relative paths may be used as redirect targets.
pub fn safe_next(next: &str) -> String {
    let ok = next.starts_with('/')
        && !next.starts_with("//")
        && !next.starts_with("/\\")
        && !next.chars().any(|c| c.is_control() || c == '\\');
    if ok && !next.is_empty() {
        next.to_string()
    } else {
        "/view/".to_string()
    }
}

fn csrf_cookie_value(headers: &HeaderMap) -> Option<String> {
    cookie_value(headers, CSRF_COOKIE).filter(|v| !v.is_empty())
}

/// True when the form's csrf field matches the CSRF cookie (constant-time).
pub fn csrf_ok(headers: &HeaderMap, form_token: &str) -> bool {
    match csrf_cookie_value(headers) {
        Some(c) => !form_token.is_empty() && ct_eq(c.as_bytes(), form_token.as_bytes()),
        None => false,
    }
}

fn csrf_cookie(token: &str, secure: bool) -> String {
    format!(
        "{CSRF_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400{}",
        if secure { "; Secure" } else { "" }
    )
}

fn session_cookie(id: &str, secure: bool) -> String {
    format!(
        "{SESSION_COOKIE}={id}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL}{}",
        if secure { "; Secure" } else { "" }
    )
}

fn clear_session_cookie(secure: bool) -> String {
    format!(
        "{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{}",
        if secure { "; Secure" } else { "" }
    )
}

/// The user name behind the request's session cookie, if the session is live and the user
/// still exists in the config.
pub fn session_user(state: &AppState, headers: &HeaderMap) -> Option<String> {
    let id = cookie_value(headers, SESSION_COOKIE)?;
    let key = sha256_hex(id.as_bytes());
    let now = now_secs();
    let mut map = state.sessions.lock().unwrap_or_else(|p| p.into_inner());
    let (expired, user) = match map.get(&key) {
        Some(s) => (now >= s.expires_at, s.user.clone()),
        None => return None,
    };
    if expired {
        map.remove(&key);
        return None;
    }
    drop(map);
    state.config().user(&user).map(|u| u.name.clone())
}

fn limited(state: &AppState, key: &str, max: usize) -> bool {
    let now = now_secs();
    let mut m = state.failures.lock().unwrap_or_else(|p| p.into_inner());
    let v = m.entry(key.to_string()).or_default();
    v.retain(|t| now.saturating_sub(*t) < WINDOW);
    v.len() >= max
}

fn record_failure(state: &AppState, key: &str) {
    let mut m = state.failures.lock().unwrap_or_else(|p| p.into_inner());
    m.entry(key.to_string()).or_default().push(now_secs());
}

fn clear_failures(state: &AppState, key: &str) {
    let mut m = state.failures.lock().unwrap_or_else(|p| p.into_inner());
    m.remove(key);
}

enum Outcome {
    Success { id: String, user: String, expires_at: u64 },
    Invalid,
    Limited,
}

/// Check the rate limits, verify the password, and on success create a new session.
fn attempt(state: &AppState, ip: &str, username: &str, password: &str, old_cookie: Option<&str>) -> Outcome {
    let ip_key = format!("ip:{ip}");
    let user_key = format!("user:{username}");
    if limited(state, &ip_key, IP_MAX_FAILURES) || limited(state, &user_key, USER_MAX_FAILURES) {
        return Outcome::Limited;
    }
    let cfg = state.config();
    let user = cfg.user(username);
    let ok = match user.and_then(|u| u.password_hash.as_deref()) {
        Some(h) => verify_password(h, password),
        None => {
            // Same work for unknown users, so response time does not reveal the name.
            let _ = verify_password(&state.dummy_hash, password);
            false
        }
    };
    let Some(user) = user.filter(|_| ok) else {
        record_failure(state, &ip_key);
        record_failure(state, &user_key);
        return Outcome::Invalid;
    };
    clear_failures(state, &user_key);

    let now = now_secs();
    let id = b64url(&random_bytes::<32>());
    let mut map = state.sessions.lock().unwrap_or_else(|p| p.into_inner());
    // Fixation defence: the old session (if any) dies, and the new id is unrelated to it.
    if let Some(old) = old_cookie {
        map.remove(&sha256_hex(old.as_bytes()));
    }
    map.retain(|_, s| now < s.expires_at);
    let expires_at = now + SESSION_TTL;
    map.insert(
        sha256_hex(id.as_bytes()),
        Session { user: user.name.clone(), expires_at },
    );
    Outcome::Success { id, user: user.name.clone(), expires_at }
}

/// `GET /login`: the form, with a CSRF cookie and matching hidden field.
pub async fn login_page(headers: HeaderMap, Query(q): Query<NextQuery>) -> Response {
    let secure = is_https(&headers);
    let (token, fresh) = match csrf_cookie_value(&headers) {
        Some(t) => (t, false),
        None => (b64url(&random_bytes::<24>()), true),
    };
    let mut extra = Vec::new();
    if fresh {
        extra.push(("set-cookie", csrf_cookie(&token, secure)));
    }
    view::respond(
        StatusCode::OK,
        view::login_html(&safe_next(&q.next), &token, None),
        &extra,
    )
}

/// `POST /login` (form or JSON).
pub async fn login_post(
    State(state): State<Arc<AppState>>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    let secure = is_https(&headers);
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"));
    let parsed: std::result::Result<LoginIn, String> = if is_json {
        serde_json::from_slice(&body).map_err(|e| format!("invalid JSON: {e}"))
    } else {
        serde_urlencoded::from_bytes(&body).map_err(|e| format!("invalid form: {e}"))
    };
    let input = match parsed {
        Ok(p) => p,
        Err(msg) => {
            return if is_json {
                json_error(StatusCode::BAD_REQUEST, "bad_request", &msg)
            } else {
                view::respond(StatusCode::BAD_REQUEST, view::text_page("Bad request", &msg), &[])
            };
        }
    };
    if !is_json && !csrf_ok(&headers, &input.csrf) {
        audit::record(
            &state.data_dir,
            &audit::Event { action: "login", actor: &input.username, via: "login", path: None, result: "csrf_failed", ip: &ip },
        );
        return view::respond(StatusCode::FORBIDDEN, view::text_page("Forbidden", "The form expired. Reload the login page and try again."), &[]);
    }
    let old = cookie_value(&headers, SESSION_COOKIE);
    let next = safe_next(&input.next);
    let token = csrf_cookie_value(&headers).unwrap_or_default();

    let st = state.clone();
    let ip2 = ip.clone();
    let username = input.username.clone();
    let password = input.password.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        attempt(&st, &ip2, &username, &password, old.as_deref())
    })
    .await;
    let outcome = match outcome {
        Ok(o) => o,
        Err(_) => return json_or_page_error(is_json, StatusCode::INTERNAL_SERVER_ERROR, "internal", "login worker failed"),
    };
    match outcome {
        Outcome::Success { id, user, expires_at } => {
            audit::record(
                &state.data_dir,
                &audit::Event { action: "login", actor: &user, via: "login", path: None, result: "ok", ip: &ip },
            );
            let cookie = session_cookie(&id, secure);
            if is_json {
                let mut resp = Json(json!({ "user": user, "expires_at": rfc3339(expires_at) })).into_response();
                resp.headers_mut().insert(header::SET_COOKIE, cookie.parse().unwrap_or_else(|_| header::HeaderValue::from_static("")));
                resp
            } else {
                view::respond(StatusCode::SEE_OTHER, String::new(), &[("set-cookie", cookie), ("location", next)])
            }
        }
        Outcome::Invalid => {
            audit::record(
                &state.data_dir,
                &audit::Event { action: "login", actor: &input.username, via: "login", path: None, result: "failed", ip: &ip },
            );
            if is_json {
                json_error(StatusCode::UNAUTHORIZED, "unauthorized", "invalid username or password")
            } else {
                view::respond(
                    StatusCode::UNAUTHORIZED,
                    view::login_html(&next, &token, Some("Invalid username or password.")),
                    &[],
                )
            }
        }
        Outcome::Limited => {
            audit::record(
                &state.data_dir,
                &audit::Event { action: "login", actor: &input.username, via: "login", path: None, result: "rate_limited", ip: &ip },
            );
            let msg = "Too many failed logins. Try again later.";
            let mut resp = if is_json {
                json_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited", msg)
            } else {
                view::respond(StatusCode::TOO_MANY_REQUESTS, view::text_page("Too many attempts", msg), &[])
            };
            resp.headers_mut().insert(header::RETRY_AFTER, header::HeaderValue::from_static("900"));
            resp
        }
    }
}

fn json_error(status: StatusCode, code: &str, message: &str) -> Response {
    (status, Json(json!({ "error": code, "message": message }))).into_response()
}

fn json_or_page_error(is_json: bool, status: StatusCode, code: &str, message: &str) -> Response {
    if is_json {
        json_error(status, code, message)
    } else {
        view::respond(status, view::text_page("Error", message), &[])
    }
}

/// `POST /logout` (form with csrf). Drops the session and clears its cookie.
pub async fn logout_post(
    State(state): State<Arc<AppState>>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = state.client_ip(&headers, peer.0);
    let secure = is_https(&headers);
    let form: LoginIn = serde_urlencoded::from_bytes(&body).unwrap_or_default();
    if !csrf_ok(&headers, &form.csrf) {
        return view::respond(StatusCode::FORBIDDEN, view::text_page("Forbidden", "Missing or wrong CSRF token."), &[]);
    }
    let user = session_user(&state, &headers);
    if let Some(id) = cookie_value(&headers, SESSION_COOKIE) {
        let mut map = state.sessions.lock().unwrap_or_else(|p| p.into_inner());
        map.remove(&sha256_hex(id.as_bytes()));
    }
    audit::record(
        &state.data_dir,
        &audit::Event {
            action: "logout",
            actor: user.as_deref().unwrap_or("-"),
            via: "session",
            path: None,
            result: "ok",
            ip: &ip,
        },
    );
    view::respond(
        StatusCode::SEE_OTHER,
        String::new(),
        &[("set-cookie", clear_session_cookie(secure)), ("location", "/login".to_string())],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_targets_must_be_local_paths() {
        assert_eq!(safe_next("/view/a.md"), "/view/a.md");
        assert_eq!(safe_next("https://evil.example/"), "/view/");
        assert_eq!(safe_next("//evil.example"), "/view/");
        assert_eq!(safe_next("/\\evil"), "/view/");
        assert_eq!(safe_next("/a\r\nSet-Cookie: x"), "/view/");
        assert_eq!(safe_next(""), "/view/");
    }

    #[test]
    fn password_hash_round_trip() {
        let h = hash_password("correct horse").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password(&h, "correct horse"));
        assert!(!verify_password(&h, "wrong"));
        assert!(!verify_password("not-a-phc-string", "x"));
    }
}
