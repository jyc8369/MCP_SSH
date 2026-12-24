//! Streamable HTTP transport. There is no authentication: access control is the network, so bind only to a
//! host-internal private address.
//!
//! Self-contained: nothing here depends on the SSH server types. `serve` takes a
//! handler factory; each MCP session gets its own handler instance, and the factory decides
//! which state those handlers share.

use anyhow::{Context, Result};
use axum::{Router, routing::get};
use rmcp::{
    ServerHandler,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
    },
};
use std::{io, net::SocketAddr, sync::Arc};
use tokio::net::TcpListener;

/// Serves MCP over streamable HTTP at `/mcp` and `/healthz` on `addr`. `factory` runs once per MCP session;
/// handlers it returns may share state.
pub async fn serve<S, F>(addr: SocketAddr, factory: F) -> Result<()>
where
    S: ServerHandler + Send + 'static,
    F: Fn() -> Result<S, io::Error> + Send + Sync + 'static,
{
    if addr.ip().is_unspecified() {
        eprintln!(
            "ssh-mcp: warning: listening on all interfaces ({addr}); there is no authentication, so this address must be on a private network"
        );
    }
    let mut config = StreamableHttpServerConfig::default();
    // Host-header checks would reject LAN clients connecting by IP; network placement is the access control here.
    if !addr.ip().is_loopback() {
        config = config.disable_allowed_hosts();
    }
    let service =
        StreamableHttpService::new(factory, Arc::new(LocalSessionManager::default()), config);
    let app = Router::new()
        .route_service("/mcp", service)
        .route("/healthz", get(|| async { "ok" }));
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind {addr}"))?;
    eprintln!("ssh-mcp: streamable HTTP listening on http://{addr}/mcp (no authentication)");
    axum::serve(listener, app)
        .await
        .context("HTTP server failed")?;
    Ok(())
}
