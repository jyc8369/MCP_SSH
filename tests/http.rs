//! Integration tests: run the real binary over HTTP and stdio with fake settings and an empty
//! host registry. No SSH connection is ever opened; the only socket is 127.0.0.1.

use serde_json::{Value, json};
use std::{fs, io::Write, net::TcpListener, os::unix::fs::PermissionsExt, path::{Path, PathBuf}, process::{Command, Stdio}, time::Duration};

const BIN: &str = env!("CARGO_BIN_EXE_ssh-mcp");
const TOKEN_A: &str = "test-token-aaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TOKEN_B: &str = "test-token-bbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const TOOLS: [&str; 6] = ["close_session", "debug", "list_servers", "open_session", "send_command", "trust_host_key"];

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ssh-mcp-it-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Fake settings pointing at one fake host in the scratch directory. The host is only listed,
/// never contacted: open_session on an unregistered name fails before any connection.
fn settings_file(dir: &Path) -> PathBuf {
    let hosts = dir.join("hosts.json");
    fs::write(&hosts, r#"[{"name":"alpha","destination":"ops@alpha.invalid","authentication":{"type":"password","password":"not-a-real-secret"}}]"#).unwrap();
    fs::set_permissions(&hosts, fs::Permissions::from_mode(0o600)).unwrap();
    let p = dir.join("settings.json");
    fs::write(&p, r#"{"host_file":"hosts.json"}"#).unwrap();
    p
}

fn token_file(dir: &Path, mode: u32, body: &str) -> PathBuf {
    let p = dir.join("tokens.txt");
    fs::write(&p, body).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
    p
}

fn free_addr() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    drop(l);
    addr
}

struct Server { child: std::process::Child, addr: String }
impl Drop for Server { fn drop(&mut self) { let _ = self.child.kill(); let _ = self.child.wait(); } }

async fn start_server(name: &str, tokens_body: &str) -> (Server, PathBuf) {
    let dir = scratch(name);
    let settings = settings_file(&dir);
    let tokens = token_file(&dir, 0o600, tokens_body);
    let addr = free_addr();
    let child = Command::new(BIN)
        .args(["--http", &addr, "--token-file", tokens.to_str().unwrap()])
        .env("SSH_SETTINGS_FILE", &settings)
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped())
        .spawn().unwrap();
    let server = Server { child, addr };
    let client = reqwest::Client::new();
    for _ in 0..100 {
        if client.get(format!("http://{}/healthz", server.addr)).send().await.is_ok() { return (server, dir); }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("server did not start");
}

/// Extracts the JSON-RPC message from an SSE body (`data: {...}`) or a plain JSON body.
fn rpc_body(text: &str) -> Value {
    for line in text.lines() {
        if let Some(data) = line.strip_prefix("data:")
            && let Ok(v) = serde_json::from_str::<Value>(data.trim()) { return v; }
    }
    serde_json::from_str(text).unwrap_or_else(|_| panic!("no JSON-RPC message in body: {text}"))
}

fn post(client: &reqwest::Client, addr: &str, token: Option<&str>, session: Option<&str>, body: &Value) -> reqwest::RequestBuilder {
    let mut req = client.post(format!("http://{addr}/mcp"))
        .header("Accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-06-18")
        .json(body);
    if let Some(t) = token { req = req.bearer_auth(t); }
    if let Some(s) = session { req = req.header("mcp-session-id", s); }
    req
}

fn init_body() -> Value {
    json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"it","version":"0"}}})
}

/// Runs initialize and notifications/initialized; returns the MCP session id.
async fn open_mcp_session(client: &reqwest::Client, addr: &str, token: &str) -> String {
    let resp = post(client, addr, Some(token), None, &init_body()).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let session = resp.headers().get("mcp-session-id").expect("session id header").to_str().unwrap().to_owned();
    let init = rpc_body(&resp.text().await.unwrap());
    assert!(init["result"]["serverInfo"]["name"].is_string(), "initialize result: {init}");
    let note = post(client, addr, Some(token), Some(&session), &json!({"jsonrpc":"2.0","method":"notifications/initialized"})).send().await.unwrap();
    assert!(note.status().is_success(), "initialized notification: {}", note.status());
    session
}

/// Calls one tool in an existing MCP session and returns the JSON-RPC message.
async fn call_tool(client: &reqwest::Client, addr: &str, token: &str, session: &str, id: u64, name: &str, arguments: Value) -> Value {
    let body = json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":arguments}});
    let resp = post(client, addr, Some(token), Some(session), &body).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    rpc_body(&resp.text().await.unwrap())
}

/// Text of a successful tool result.
fn result_text(msg: &Value) -> String {
    msg["result"]["content"][0]["text"].as_str().unwrap_or_else(|| panic!("no text result: {msg}")).to_owned()
}

/// Runs initialize, notifications/initialized, and tools/list; returns (session id, tool names).
async fn handshake(addr: &str, token: &str) -> (String, Vec<String>) {
    let client = reqwest::Client::new();
    let session = open_mcp_session(&client, addr, token).await;
    let list = post(&client, addr, Some(token), Some(&session), &json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})).send().await.unwrap();
    assert_eq!(list.status(), 200);
    let msg = rpc_body(&list.text().await.unwrap());
    let mut names: Vec<String> = msg["result"]["tools"].as_array().expect("tools array").iter()
        .map(|t| t["name"].as_str().unwrap().to_owned()).collect();
    names.sort();
    (session, names)
}

fn expected_tools() -> Vec<String> {
    let mut v: Vec<String> = TOOLS.iter().map(|s| s.to_string()).collect();
    v.sort();
    v
}

#[tokio::test]
async fn http_initialize_and_tools_list_with_valid_token() {
    let body = format!("# clients\nlaptop:{TOKEN_A}\nphone:{TOKEN_B}\n");
    let (server, _dir) = start_server("valid", &body).await;
    let (_session, names) = handshake(&server.addr, TOKEN_A).await;
    assert_eq!(names, expected_tools());
}

#[tokio::test]
async fn each_client_gets_its_own_session() {
    let body = format!("laptop:{TOKEN_A}\nphone:{TOKEN_B}\n");
    let (server, _dir) = start_server("sessions", &body).await;
    let (s1, _) = handshake(&server.addr, TOKEN_A).await;
    let (s2, _) = handshake(&server.addr, TOKEN_B).await;
    assert_ne!(s1, s2);
}

#[tokio::test]
async fn missing_authorization_is_401() {
    let (server, _dir) = start_server("noauth", &format!("laptop:{TOKEN_A}\n")).await;
    let client = reqwest::Client::new();
    let resp = post(&client, &server.addr, None, None, &init_body()).send().await.unwrap();
    assert_eq!(resp.status(), 401);
    assert!(resp.text().await.unwrap().is_empty());
}

#[tokio::test]
async fn wrong_token_is_401() {
    let (server, _dir) = start_server("wrong", &format!("laptop:{TOKEN_A}\n")).await;
    let client = reqwest::Client::new();
    let resp = post(&client, &server.addr, Some(TOKEN_B), None, &init_body()).send().await.unwrap();
    assert_eq!(resp.status(), 401);
    let resp = client.post(format!("http://{}/mcp", server.addr)).header("Authorization", format!("Basic {TOKEN_A}")).json(&init_body()).send().await.unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn healthz_is_ok_without_auth() {
    let (server, _dir) = start_server("healthz", &format!("laptop:{TOKEN_A}\n")).await;
    let resp = reqwest::get(format!("http://{}/healthz", server.addr)).await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "ok");
}

#[tokio::test]
async fn sessions_are_isolated_per_client() {
    let body = format!("laptop:{TOKEN_A}\nphone:{TOKEN_B}\n");
    let (server, _dir) = start_server("isolation", &body).await;
    let client = reqwest::Client::new();
    let a = open_mcp_session(&client, &server.addr, TOKEN_A).await;
    let b = open_mcp_session(&client, &server.addr, TOKEN_B).await;

    // Both sessions see the same registry, each through its own handler.
    for (token, session) in [(TOKEN_A, &a), (TOKEN_B, &b)] {
        let msg = call_tool(&client, &server.addr, token, session, 10, "list_servers", json!({})).await;
        assert!(msg["error"].is_null(), "list_servers failed: {msg}");
        assert!(result_text(&msg).contains("alpha"), "list_servers: {msg}");
    }

    // A fails to open a session on a host that is not registered. This is recorded in A's handler only.
    let failed = call_tool(&client, &server.addr, TOKEN_A, &a, 11, "open_session", json!({"server":"ghost"})).await;
    assert!(!failed["error"].is_null(), "open_session on unknown host should fail: {failed}");
    let a_debug = result_text(&call_tool(&client, &server.addr, TOKEN_A, &a, 12, "debug", json!({})).await);
    assert!(a_debug.contains("open_session") && a_debug.contains("ghost"), "A debug: {a_debug}");

    // B has no failure record, so it must not see A's failure.
    let b_debug = result_text(&call_tool(&client, &server.addr, TOKEN_B, &b, 13, "debug", json!({})).await);
    assert!(b_debug.contains("No SSH MCP failures"), "B debug leaked state: {b_debug}");

    // A session_id that does not exist in a handler is rejected, including one from another session.
    let bogus = call_tool(&client, &server.addr, TOKEN_B, &b, 14, "send_command", json!({"session_id":"00000000-0000-0000-0000-000000000000","command":"true"})).await;
    assert!(!bogus["error"].is_null(), "unknown session_id should be rejected: {bogus}");
    let close = call_tool(&client, &server.addr, TOKEN_B, &b, 15, "close_session", json!({"session_id":"00000000-0000-0000-0000-000000000000"})).await;
    assert!(!close["error"].is_null() || close["result"]["isError"] == json!(true), "close_session of unknown id: {close}");
}

#[test]
fn token_file_readable_by_others_refuses_to_start() {
    let dir = scratch("mode644");
    let settings = settings_file(&dir);
    let tokens = token_file(&dir, 0o644, &format!("laptop:{TOKEN_A}\n"));
    let out = Command::new(BIN)
        .args(["--http", &free_addr(), "--token-file", tokens.to_str().unwrap()])
        .env("SSH_SETTINGS_FILE", &settings)
        .output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("chmod 600"));
}

#[test]
fn http_without_token_file_refuses_to_start() {
    let out = Command::new(BIN).args(["--http", &free_addr()]).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--token-file"));
}

#[test]
fn token_file_without_http_refuses_to_start() {
    let dir = scratch("tokenonly");
    let tokens = token_file(&dir, 0o600, &format!("laptop:{TOKEN_A}\n"));
    let out = Command::new(BIN).args(["--token-file", tokens.to_str().unwrap()]).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--http"));
}

#[test]
fn malformed_token_file_refuses_to_start() {
    let dir = scratch("malformed");
    let settings = settings_file(&dir);
    let tokens = token_file(&dir, 0o600, "laptop:too-short\n");
    let out = Command::new(BIN)
        .args(["--http", &free_addr(), "--token-file", tokens.to_str().unwrap()])
        .env("SSH_SETTINGS_FILE", &settings)
        .output().unwrap();
    assert!(!out.status.success());
}

#[test]
fn help_describes_both_modes() {
    let out = Command::new(BIN).arg("--help").output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("--http") && text.contains("--token-file") && text.contains("/mcp") && text.contains("stdio"));
}

#[test]
fn stdio_mode_lists_same_tools() {
    let dir = scratch("stdio");
    let settings = settings_file(&dir);
    let mut child = Command::new(BIN)
        .env("SSH_SETTINGS_FILE", &settings)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
        .spawn().unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for msg in [init_body(), json!({"jsonrpc":"2.0","method":"notifications/initialized"}), json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})] {
            writeln!(stdin, "{msg}").unwrap();
        }
    }
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let list = text.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).find(|v| v["id"] == 2).expect("tools/list response");
    let mut names: Vec<String> = list["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_owned()).collect();
    names.sort();
    assert_eq!(names, expected_tools());
}
