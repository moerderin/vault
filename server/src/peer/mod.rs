//! Federation between Vault servers (PROTOCOL.md). H1 laid out the module boundaries; each
//! submodule is owned by one later step and is a stub until then.

pub mod cli;
pub mod client;
pub mod fanout;
pub mod handshake;
pub mod identity;
pub mod limits;
pub mod links;
pub mod mounts;
pub mod ops;
pub mod registry;
pub mod replay;
pub mod rotate;
pub mod sig;
pub mod verify;
pub mod viewer;

use std::sync::Arc;

use axum::Router;

use crate::http::AppState;

/// Peer-facing routes (`/v1/peer/*`, mounted by `http::app`). Empty until F6a/F7a add theirs;
/// they add `.route(...)` here (or merge their own sub-router) and never touch `http.rs`.
pub fn router(_state: Arc<AppState>) -> Router<Arc<AppState>> {
    // The per-router context (verifier, replay cache, registry lock) is layered on last so every
    // route above it can extract `Extension<Arc<handshake::PeerCtx>>`.
    let ctx = Arc::new(handshake::PeerCtx::new());
    let ops_ctx = Arc::new(ops::OpsCtx::new());
    Router::new().merge(handshake::routes()).merge(ops::routes()).merge(rotate::routes()).merge(crate::access::inbound::routes()).merge(crate::access::outbound::routes()).layer(axum::Extension(ctx)).layer(axum::Extension(ops_ctx)).layer(axum::Extension(Arc::new(crate::access::inbound::AccessCtx::new())))
}
