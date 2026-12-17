mod common;

use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    Router,
};
use common::{read_raw, setup, ALICE, BOB};
use serde_json::{json, Value};
use tower::ServiceExt;

async fn call(app: &Router, token: Option<&str>, op: &str, body: &str) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method("POST")
        .uri(format!("/api/{op}"))
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(t) = token {
        req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    let resp = app
        .clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn missing_or_wrong_token_is_unauthorized() {
    let dir = setup("http_auth");
    let app = vault::http::app(&dir).unwrap();

    let (s, v) = call(&app, None, "whoami", "{}").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(v["error"], "unauthorized");

    let (s, v) = call(&app, Some("not-a-token"), "whoami", "{}").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(v["error"], "unauthorized");
}

#[tokio::test]
async fn whoami_reports_user_and_grants() {
    let dir = setup("http_whoami");
    let app = vault::http::app(&dir).unwrap();
    let (s, v) = call(&app, Some(ALICE), "whoami", "").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["user"], "alice");
    assert_eq!(v["grants"][0]["folder"], "projects");
    assert_eq!(v["grants"][0]["access"], "readwrite");
}

#[tokio::test]
async fn forbidden_write_is_403_typed_and_not_applied() {
    let dir = setup("http_forbidden");
    let app = vault::http::app(&dir).unwrap();
    let body = json!({"path": "shared/x.md", "content": "hi"}).to_string();
    let (s, v) = call(&app, Some(BOB), "write", &body).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(v["error"], "forbidden");
    assert!(v["message"].is_string());
    assert!(!dir.join("notes/shared/x.md").exists());
}

#[tokio::test]
async fn identifier_alias_and_append_create_work_over_http() {
    let dir = setup("http_identifier");
    let app = vault::http::app(&dir).unwrap();
    let body = json!({"identifier": "projects/h.md", "content": "a\n", "append": true}).to_string();
    let (s, v) = call(&app, Some(ALICE), "write", &body).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["created"], true);
    assert_eq!(read_raw(&dir, "projects/h.md"), "a\n");

    let (s, v) = call(&app, Some(ALICE), "read", r#"{"identifier":"projects/h.md"}"#).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["content"], "a\n");
    assert!(v["checksum"].as_str().unwrap().len() == 64);
}

#[tokio::test]
async fn conflict_is_409_and_bad_input_is_400() {
    let dir = setup("http_codes");
    let app = vault::http::app(&dir).unwrap();

    let body = json!({"path": "projects/c.md", "content": "v1"}).to_string();
    assert_eq!(call(&app, Some(ALICE), "write", &body).await.0, StatusCode::OK);
    let body = json!({"path": "projects/c.md", "content": "v2", "expected_checksum": "00"}).to_string();
    let (s, v) = call(&app, Some(ALICE), "write", &body).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(v["error"], "conflict");

    let (s, v) = call(&app, Some(ALICE), "write", "{not json").await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"], "bad_request");

    let (s, v) = call(&app, Some(ALICE), "frobnicate", "{}").await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"], "bad_request");

    let (s, v) = call(&app, Some(ALICE), "read", r#"{"path":"projects/../../x.md"}"#).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"], "bad_request");

    let (s, v) = call(&app, Some(ALICE), "read", r#"{"path":"projects/none.md"}"#).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(v["error"], "not_found");
}
