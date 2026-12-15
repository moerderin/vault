mod common;

use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    Router,
};
use common::{read_raw, setup, ALICE, BOB};
use serde_json::{json, Value};
use tower::ServiceExt;

async fn rpc(app: &Router, token: Option<&str>, msg: Value) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream");
    if let Some(t) = token {
        req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    let resp = app
        .clone()
        .oneshot(req.body(Body::from(msg.to_string())).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// Call a tool and return (isError, parsed text payload).
async fn tool(app: &Router, token: &str, name: &str, args: Value) -> (bool, Value) {
    let (s, v) = rpc(
        app,
        Some(token),
        json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":name,"arguments":args}}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let result = &v["result"];
    let text = result["content"][0]["text"].as_str().unwrap();
    (result["isError"].as_bool().unwrap(), serde_json::from_str(text).unwrap())
}

#[tokio::test]
async fn initialize_echoes_supported_version_and_advertises_tools() {
    let dir = setup("mcp_init");
    let app = shelf::http::app(&dir).unwrap();
    let (s, v) = rpc(
        &app,
        Some(ALICE),
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["id"], 1);
    assert_eq!(v["result"]["protocolVersion"], "2025-03-26");
    assert!(v["result"]["capabilities"]["tools"].is_object());
    assert_eq!(v["result"]["serverInfo"]["name"], "shelf");

    // Unknown version falls back to the default we support.
    let (_, v) = rpc(
        &app,
        Some(ALICE),
        json!({"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}),
    )
    .await;
    assert_eq!(v["result"]["protocolVersion"], "2025-03-26");
}

#[tokio::test]
async fn notifications_get_202_and_ping_works() {
    let dir = setup("mcp_notify");
    let app = shelf::http::app(&dir).unwrap();
    let (s, v) = rpc(&app, Some(ALICE), json!({"jsonrpc":"2.0","method":"notifications/initialized"})).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    assert_eq!(v, Value::Null);

    let (s, v) = rpc(&app, Some(ALICE), json!({"jsonrpc":"2.0","id":3,"method":"ping"})).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["result"], json!({}));

    let (_, v) = rpc(&app, Some(ALICE), json!({"jsonrpc":"2.0","id":4,"method":"bogus/method"})).await;
    assert_eq!(v["error"]["code"], -32601);
}

#[tokio::test]
async fn tools_list_names_every_tool_with_schema() {
    let dir = setup("mcp_list");
    let app = shelf::http::app(&dir).unwrap();
    let (_, v) = rpc(&app, Some(ALICE), json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).await;
    let tools = v["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    for expected in ["list", "read", "search", "write", "edit", "delete", "whoami"] {
        assert!(names.contains(&expected), "missing tool {expected}: {names:?}");
    }
    let write = tools.iter().find(|t| t["name"] == "write").unwrap();
    assert_eq!(write["inputSchema"]["type"], "object");
    assert!(write["description"].as_str().unwrap().contains("REPLACES"));
}

#[tokio::test]
async fn read_only_token_cannot_write_via_mcp_and_gets_is_error() {
    let dir = setup("mcp_readonly");
    common::seed(&dir, "shared/a.md", "original");
    let app = shelf::http::app(&dir).unwrap();

    let (is_error, payload) = tool(&app, BOB, "write", json!({"path":"shared/a.md","content":"hacked"})).await;
    assert!(is_error);
    assert_eq!(payload["error"], "forbidden");
    assert!(payload["message"].is_string());
    assert_eq!(read_raw(&dir, "shared/a.md"), "original");

    let (is_error, payload) = tool(&app, BOB, "write", json!({"identifier":"shared/new","content":"x"})).await;
    assert!(is_error);
    assert_eq!(payload["error"], "forbidden");
    assert!(!dir.join("notes/shared/new.md").exists());

    // Reads of the granted folder still work for the same token.
    let (is_error, payload) = tool(&app, BOB, "read", json!({"path":"shared/a"})).await;
    assert!(!is_error);
    assert_eq!(payload["content"], "original");
}

#[tokio::test]
async fn outside_grant_is_is_error_not_success() {
    let dir = setup("mcp_outside");
    common::seed(&dir, "secret/s.md", "nope");
    let app = shelf::http::app(&dir).unwrap();
    let (is_error, payload) = tool(&app, ALICE, "read", json!({"path":"secret/s.md"})).await;
    assert!(is_error);
    assert_eq!(payload["error"], "forbidden");
}

#[tokio::test]
async fn forgiving_write_append_creates_and_whoami_ignores_project() {
    let dir = setup("mcp_forgiving");
    let app = shelf::http::app(&dir).unwrap();
    let (is_error, payload) = tool(
        &app,
        ALICE,
        "write",
        json!({"identifier":"projects/log","content":"line\n","append":true,"project":"ignored"}),
    )
    .await;
    assert!(!is_error, "{payload}");
    assert_eq!(payload["created"], true);
    assert_eq!(read_raw(&dir, "projects/log.md"), "line\n");

    let (is_error, payload) = tool(&app, ALICE, "whoami", json!({"project":"x"})).await;
    assert!(!is_error);
    assert_eq!(payload["user"], "alice");
}

#[tokio::test]
async fn unauthorized_is_http_401_not_a_tool_result() {
    let dir = setup("mcp_unauth");
    let app = shelf::http::app(&dir).unwrap();
    let (s, v) = rpc(&app, None, json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(v["error"], "unauthorized");

    let (s, v) = rpc(&app, Some("wrong"), json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(v["error"], "unauthorized");
}

#[tokio::test]
async fn unknown_tool_is_a_protocol_error() {
    let dir = setup("mcp_unknown_tool");
    let app = shelf::http::app(&dir).unwrap();
    let (_, v) = rpc(
        &app,
        Some(ALICE),
        json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"nuke","arguments":{}}}),
    )
    .await;
    assert_eq!(v["error"]["code"], -32602);
}

#[tokio::test]
async fn ordinary_tokens_do_not_see_or_call_admin_tools() {
    let dir = setup("mcp_no_admin");
    let app = shelf::http::app(&dir).unwrap();
    let (_, v) = rpc(&app, Some(ALICE), json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).await;
    let names: Vec<&str> = v["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(names.contains(&"read"));
    assert!(!names.iter().any(|n| n.starts_with("admin_")), "{names:?}");
    let (is_error, payload) = tool(&app, ALICE, "admin_list_users", json!({})).await;
    assert!(is_error);
    assert_eq!(payload["error"], "forbidden");
}

#[tokio::test]
async fn requester_access_tools_are_listed_for_every_token_with_plain_descriptions() {
    let dir = setup("mcp_access_list");
    let app = shelf::http::app(&dir).unwrap();
    for token in [ALICE, BOB] {
        let (_, v) = rpc(&app, Some(token), json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).await;
        let tools = v["result"]["tools"].as_array().unwrap();
        for name in ["request_access", "list_my_access_requests", "access_request_status", "withdraw_access_request", "release_access", "list_access_requests", "answer_access_request"] {
            let t = tools.iter().find(|t| t["name"] == name).unwrap_or_else(|| panic!("missing {name}"));
            assert_eq!(t["inputSchema"]["type"], "object");
        }
        let desc = |n: &str| tools.iter().find(|t| t["name"] == n).unwrap()["description"].as_str().unwrap().to_string();
        let r = desc("request_access");
        assert!(r.contains("HUMAN") && r.contains("untrusted") && r.contains("days") && r.contains("Do NOT poll"), "{r}");
        let l = desc("list_my_access_requests");
        assert!(l.contains("empty list means") && l.contains("untrusted") && l.contains("do not poll"), "{l}");
        assert!(desc("access_request_status").contains("Do not call this in a loop"));
    }
}

#[tokio::test]
async fn request_access_without_a_peer_host_is_a_tool_error_not_a_crash() {
    let dir = setup("mcp_access_nohost");
    let app = shelf::http::app(&dir).unwrap();
    let (is_error, v) = tool(&app, ALICE, "request_access", json!({"target":"zed@other.example","reason":"x"})).await;
    assert!(is_error, "{v}");
    let (is_error, v) = tool(&app, ALICE, "list_my_access_requests", json!({})).await;
    // no peer host: the same refusal; never a panic
    assert!(is_error || v["requests"].as_array().is_some_and(|a| a.is_empty()), "{v}");
}
