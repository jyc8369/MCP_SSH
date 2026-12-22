//! Streamable HTTP transport with bearer-token auth.
//!
//! Self-contained: nothing here depends on the SSH server types. `serve` takes a
//! session factory, so each MCP session gets its own handler instance.

use anyhow::{Context, Result, bail};
use axum::{Router, extract::{Request, State}, http::{StatusCode, header}, middleware::{self, Next}, response::{IntoResponse, Response}, routing::get};
use rmcp::{ServerHandler, transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager}};
use std::{fs, io, net::SocketAddr, path::Path, sync::Arc};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;

/// One authorized client: a label for logs and the secret bearer token.
#[derive(Clone)]
pub struct ClientToken {
    pub label: String,
    token: String,
}

impl std::fmt::Debug for ClientToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientToken").field("label", &self.label).field("token", &"***").finish()
    }
}

const MIN_TOKEN_LEN: usize = 32;

/// Parses the token file body: one `label:token` per line, blank lines and `#` comments allowed.
pub fn parse_token_file(content: &str) -> Result<Vec<ClientToken>> {
    let mut clients: Vec<ClientToken> = Vec::new();
    for (index, raw) in content.lines().enumerate() {
        let line_no = index + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') { continue; }
        let Some((label, token)) = line.split_once(':') else { bail!("token file line {line_no}: expected label:token"); };
        if label.is_empty() || label.len() > 32 || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            bail!("token file line {line_no}: label must be 1 to 32 characters of [A-Za-z0-9_-]");
        }
        if token.len() < MIN_TOKEN_LEN || !token.bytes().all(|b| b.is_ascii_graphic()) {
            bail!("token file line {line_no}: token must be at least {MIN_TOKEN_LEN} printable ASCII characters");
        }
        if clients.iter().any(|c| c.label == label) { bail!("token file line {line_no}: duplicate label {label}"); }
        if clients.iter().any(|c| c.token == token) { bail!("token file line {line_no}: duplicate token"); }
        clients.push(ClientToken { label: label.to_owned(), token: token.to_owned() });
    }
    if clients.is_empty() { bail!("token file has no entries"); }
    Ok(clients)
}

#[cfg(unix)]
fn check_token_file_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path).with_context(|| format!("token file {}", path.display()))?.permissions().mode() & 0o777;
    if mode & 0o077 != 0 { bail!("{} must not be accessible by group or others (mode {:03o}); run chmod 600 on it", path.display(), mode); }
    Ok(())
}
#[cfg(not(unix))]
fn check_token_file_permissions(_path: &Path) -> Result<()> { Ok(()) }

/// Reads and validates the token file. Refuses a missing, unreadable, malformed, empty, or group/other-readable file.
pub fn load_token_file(path: &Path) -> Result<Vec<ClientToken>> {
    check_token_file_permissions(path)?;
    let content = fs::read_to_string(path).with_context(|| format!("read token file {}", path.display()))?;
    parse_token_file(&content).with_context(|| format!("invalid token file {}", path.display()))
}

fn bearer_token(header_value: &str) -> Option<&str> {
    let (scheme, token) = header_value.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim()).filter(|t| !t.is_empty())
}

/// Compares against every entry, without stopping early, so timing does not reveal which entry matched.
fn find_client<'a>(clients: &'a [ClientToken], presented: &str) -> Option<&'a str> {
    let mut found = None;
    for client in clients {
        if bool::from(client.token.as_bytes().ct_eq(presented.as_bytes())) { found = Some(client.label.as_str()); }
    }
    found
}

async fn authenticate(State(clients): State<Arc<Vec<ClientToken>>>, req: Request, next: Next) -> Response {
    let presented = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(bearer_token);
    match presented.and_then(|token| find_client(&clients, token)) {
        Some(label) => {
            eprintln!("ssh-mcp: http client={label} method={}", req.method());
            next.run(req).await
        }
        None => (StatusCode::UNAUTHORIZED, [(header::WWW_AUTHENTICATE, "Bearer")]).into_response(),
    }
}

/// Serves MCP over streamable HTTP at `/mcp` and `/healthz` on `addr`. `factory` runs once per MCP session.
pub async fn serve<S, F>(addr: SocketAddr, clients: Vec<ClientToken>, factory: F) -> Result<()>
where
    S: ServerHandler + Send + 'static,
    F: Fn() -> Result<S, io::Error> + Send + Sync + 'static,
{
    if addr.ip().is_unspecified() {
        eprintln!("ssh-mcp: warning: listening on all interfaces ({addr}); bearer tokens are the only protection");
    }
    let mut config = StreamableHttpServerConfig::default();
    // Host-header checks would reject LAN clients connecting by IP; the bearer token is the access control here.
    if !addr.ip().is_loopback() { config = config.disable_allowed_hosts(); }
    let service = StreamableHttpService::new(factory, Arc::new(LocalSessionManager::default()), config);
    let app = Router::new()
        .route_service("/mcp", service)
        .route_layer(middleware::from_fn_with_state(Arc::new(clients), authenticate))
        .route("/healthz", get(|| async { "ok" }));
    let listener = TcpListener::bind(addr).await.with_context(|| format!("bind {addr}"))?;
    eprintln!("ssh-mcp: streamable HTTP listening on http://{addr}/mcp");
    axum::serve(listener, app).await.context("HTTP server failed")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const TOKEN_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn parses_labels_comments_and_blank_lines() {
        let body = format!("# comment\n\nlaptop:{TOKEN_A}\n  phone_2-x:{TOKEN_B}  \n");
        let clients = parse_token_file(&body).unwrap();
        assert_eq!(clients.iter().map(|c| c.label.as_str()).collect::<Vec<_>>(), vec!["laptop", "phone_2-x"]);
        assert_eq!(find_client(&clients, TOKEN_B), Some("phone_2-x"));
    }

    #[test]
    fn rejects_empty_and_comment_only_files() {
        assert!(parse_token_file("").is_err());
        assert!(parse_token_file("# nothing\n\n").is_err());
    }

    #[test]
    fn rejects_malformed_lines() {
        assert!(parse_token_file(&format!("no-colon-{TOKEN_A}")).is_err());
        assert!(parse_token_file(&format!("bad label:{TOKEN_A}")).is_err());
        assert!(parse_token_file(&format!(":{TOKEN_A}")).is_err());
        assert!(parse_token_file(&format!("{}:{TOKEN_A}", "x".repeat(33))).is_err());
    }

    #[test]
    fn rejects_short_or_non_ascii_tokens() {
        assert!(parse_token_file("a:short").is_err());
        assert!(parse_token_file("a:ééééééééééééééééééééééééééééééééé").is_err());
    }

    #[test]
    fn rejects_duplicate_labels_and_tokens() {
        assert!(parse_token_file(&format!("a:{TOKEN_A}\na:{TOKEN_B}")).is_err());
        assert!(parse_token_file(&format!("a:{TOKEN_A}\nb:{TOKEN_A}")).is_err());
    }

    #[test]
    fn bearer_scheme_is_case_insensitive() {
        assert_eq!(bearer_token("Bearer abc"), Some("abc"));
        assert_eq!(bearer_token("bearer abc"), Some("abc"));
        assert_eq!(bearer_token("Basic abc"), None);
        assert_eq!(bearer_token("Bearer "), None);
        assert_eq!(bearer_token("Bearer"), None);
    }

    #[test]
    fn token_debug_redacts_secret() {
        let c = parse_token_file(&format!("a:{TOKEN_A}")).unwrap();
        assert!(!format!("{:?}", c[0]).contains(TOKEN_A));
    }

    #[cfg(unix)]
    #[test]
    fn token_file_mode_must_exclude_group_and_others() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("lark-mcp-http-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("tokens");
        fs::write(&p, format!("a:{TOKEN_A}\n")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_token_file(&p).unwrap_err().to_string().contains("chmod 600"));
        fs::set_permissions(&p, fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(load_token_file(&p).unwrap().len(), 1);
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(load_token_file(&p).unwrap().len(), 1);
        fs::remove_file(&p).unwrap();
        assert!(load_token_file(&p).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
