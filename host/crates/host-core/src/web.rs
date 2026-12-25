//! Local Web Dashboard HTTP + WebSocket API (`127.0.0.1:<ui-port>`).
//! Never binds to `0.0.0.0` so host control/PIN rotation remains strictly local.

use crate::state::{ConfigPatch, HostState};
use anyhow::Result;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use tracing::{info, warn};

const DASHBOARD_HTML: &str = include_str!("../../../ui/index.html");

pub type SharedHostState = Arc<RwLock<HostState>>;

pub fn build_router(state: SharedHostState) -> Router {
    Router::new()
        .route("/", get(index_handler))
        .route("/api/status", get(status_handler))
        .route("/api/pin/rotate", post(rotate_pin_handler))
        .route("/api/config", post(config_handler))
        .route("/api/session/disconnect", post(disconnect_handler))
        .route("/api/devices/:id/revoke", post(revoke_device_handler))
        .route("/ws", get(ws_handler))
        .with_state(state)
}

/// Binds strictly to `127.0.0.1:<requested_port>`, falling back to an ephemeral
/// loopback port if `<requested_port>` is already occupied.
pub async fn bind_local_dashboard(requested_port: u16) -> Result<(TcpListener, u16)> {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), requested_port);
    match TcpListener::bind(addr).await {
        Ok(listener) => {
            let actual = listener.local_addr()?.port();
            Ok((listener, actual))
        }
        Err(err) => {
            warn!(
                requested_port,
                %err,
                "ui port occupied on 127.0.0.1; falling back to ephemeral port"
            );
            let fallback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
            let listener = TcpListener::bind(fallback).await?;
            let actual = listener.local_addr()?.port();
            Ok((listener, actual))
        }
    }
}

pub async fn serve_dashboard(listener: TcpListener, state: SharedHostState) -> Result<()> {
    let addr = listener.local_addr()?;
    info!(url = %format!("http://{addr}"), "ScreenLink Web Dashboard listening on loopback");
    let app = build_router(state);
    axum::serve(listener, app).await?;
    Ok(())
}

async fn index_handler() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

async fn status_handler(State(state): State<SharedHostState>) -> impl IntoResponse {
    let guard = state.read().await;
    Json(guard.status_response())
}

async fn rotate_pin_handler(State(state): State<SharedHostState>) -> impl IntoResponse {
    let mut guard = state.write().await;
    let pin = guard.rotate_pin();
    let qr_uri = guard.qr_uri();
    let qr_svg = guard.qr_svg();
    Json(json!({
        "pin": pin,
        "qr_uri": qr_uri,
        "qr_svg": qr_svg,
    }))
}

async fn config_handler(
    State(state): State<SharedHostState>,
    Json(patch): Json<ConfigPatch>,
) -> impl IntoResponse {
    let mut guard = state.write().await;
    guard.apply_config_patch(patch);
    Json(guard.display_config.clone())
}

async fn disconnect_handler(State(state): State<SharedHostState>) -> impl IntoResponse {
    let guard = state.read().await;
    let had_session = guard.active_session.is_some();
    if let Some(ref tx) = guard.disconnect_signal {
        let _ = tx.send(true);
    }
    Json(json!({
        "disconnected": had_session,
        "ok": true
    }))
}

async fn revoke_device_handler(
    State(state): State<SharedHostState>,
    Path(device_id): Path<String>,
) -> impl IntoResponse {
    let mut guard = state.write().await;
    if guard.revoke_device(&device_id) {
        (
            StatusCode::OK,
            Json(json!({ "revoked": true, "device_id": device_id })),
        )
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "revoked": false, "error": "device_not_found" })),
        )
    }
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<SharedHostState>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| ws_stream_loop(socket, state))
}

async fn ws_stream_loop(mut socket: WebSocket, state: SharedHostState) {
    let mut ticker = tokio::time::interval(Duration::from_millis(500));
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let payload = {
                    let guard = state.read().await;
                    serde_json::to_string(&guard.status_response()).unwrap_or_default()
                };
                if socket.send(Message::Text(payload)).await.is_err() {
                    break;
                }
            }
            msg = socket.recv() => {
                match msg {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }
}
