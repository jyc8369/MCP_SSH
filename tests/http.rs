//! Integration tests: run the real binary over HTTP and stdio with fake settings. The tests of
//! the first kind never open an SSH connection. The end-to-end tests at the bottom connect the
//! binary to the in-process SSH server of `support`, which runs real shells; the only sockets are
//! on 127.0.0.1.

mod support;

use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

const BIN: &str = env!("CARGO_BIN_EXE_ssh-mcp");
const TOOLS: [&str; 6] = [
    "close_session",
    "debug",
    "list_servers",
    "open_session",
    "send_command",
    "trust_host_key",
];

/// A scratch directory that is removed when it goes out of scope.
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch(name: &str) -> Scratch {
    let dir = std::env::temp_dir().join(format!("ssh-mcp-it-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    Scratch(dir)
}

/// Fake settings pointing at one fake host in the scratch directory. The host is only listed,
/// never contacted: open_session on an unregistered name fails before any connection.
fn settings_file(dir: &Path, hosts_json: &str) -> PathBuf {
    let hosts = dir.join("hosts.json");
    fs::write(&hosts, hosts_json).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&hosts, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let p = dir.join("settings.json");
    fs::write(&p, r#"{"host_file":"hosts.json"}"#).unwrap();
    p
}

fn free_addr() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    drop(l);
    addr
}

struct Server {
    child: std::process::Child,
    addr: String,
    dir: Scratch,
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

const FAKE_HOST: &str = r#"[{"name":"alpha","destination":"ops@alpha.invalid","authentication":{"type":"password","password":"not-a-real-secret"}}]"#;

async fn start_server(name: &str) -> Server {
    start_server_with(name, FAKE_HOST, None).await
}

/// Starts the binary with the given registry. `home` becomes its HOME, where it looks for
/// `.ssh/known_hosts`.
async fn start_server_with(name: &str, hosts_json: &str, home: Option<&Path>) -> Server {
    let dir = scratch(name);
    let settings = settings_file(&dir.0, hosts_json);
    let addr = free_addr();
    let mut command = Command::new(BIN);
    command
        .args(["--http", &addr])
        .env("SSH_SETTINGS_FILE", &settings);
    if let Some(home) = home {
        command.env("HOME", home);
    }
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let server = Server { child, addr, dir };
    let client = reqwest::Client::new();
    for _ in 0..100 {
        if client
            .get(format!("http://{}/healthz", server.addr))
            .send()
            .await
            .is_ok()
        {
            return server;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("server did not start");
}

/// Extracts the JSON-RPC message from an SSE body (`data: {...}`) or a plain JSON body.
fn rpc_body(text: &str) -> Value {
    for line in text.lines() {
        if let Some(data) = line.strip_prefix("data:")
            && let Ok(v) = serde_json::from_str::<Value>(data.trim())
        {
            return v;
        }
    }
    serde_json::from_str(text).unwrap_or_else(|_| panic!("no JSON-RPC message in body: {text}"))
}

fn post(
    client: &reqwest::Client,
    addr: &str,
    session: Option<&str>,
    body: &Value,
) -> reqwest::RequestBuilder {
    let mut req = client
        .post(format!("http://{addr}/mcp"))
        .header("Accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-06-18")
        .json(body);
    if let Some(s) = session {
        req = req.header("mcp-session-id", s);
    }
    req
}

fn init_body() -> Value {
    json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"it","version":"0"}}})
}

/// Runs initialize and notifications/initialized; returns the MCP session id.
async fn open_mcp_session(client: &reqwest::Client, addr: &str) -> String {
    let resp = post(client, addr, None, &init_body()).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let session = resp
        .headers()
        .get("mcp-session-id")
        .expect("session id header")
        .to_str()
        .unwrap()
        .to_owned();
    let init = rpc_body(&resp.text().await.unwrap());
    assert_eq!(
        init["result"]["serverInfo"]["name"], "ssh-mcp",
        "initialize result: {init}"
    );
    assert_eq!(
        init["result"]["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION"),
        "initialize result: {init}"
    );
    let note = post(
        client,
        addr,
        Some(&session),
        &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    )
    .send()
    .await
    .unwrap();
    assert!(
        note.status().is_success(),
        "initialized notification: {}",
        note.status()
    );
    session
}

/// Calls one tool in an existing MCP session and returns the JSON-RPC message.
async fn call_tool(
    client: &reqwest::Client,
    addr: &str,
    session: &str,
    id: u64,
    name: &str,
    arguments: Value,
) -> Value {
    let body = json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":arguments}});
    let resp = post(client, addr, Some(session), &body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    rpc_body(&resp.text().await.unwrap())
}

/// Text of a successful tool result.
fn result_text(msg: &Value) -> String {
    msg["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("no text result: {msg}"))
        .to_owned()
}

/// Runs initialize, notifications/initialized, and tools/list; returns (session id, tool names).
async fn handshake(addr: &str) -> (String, Vec<String>) {
    let client = reqwest::Client::new();
    let session = open_mcp_session(&client, addr).await;
    let list = post(
        &client,
        addr,
        Some(&session),
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(list.status(), 200);
    let msg = rpc_body(&list.text().await.unwrap());
    let mut names: Vec<String> = msg["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    names.sort();
    (session, names)
}

fn expected_tools() -> Vec<String> {
    let mut v: Vec<String> = TOOLS.iter().map(|s| s.to_string()).collect();
    v.sort();
    v
}

#[tokio::test]
async fn sessions_and_debug_record_are_shared_across_clients() {
    let server = start_server("shared").await;
    let client = reqwest::Client::new();
    let a = open_mcp_session(&client, &server.addr).await;
    let b = open_mcp_session(&client, &server.addr).await;
    assert_ne!(a, b, "the two clients must be separate MCP sessions");

    // list_servers works in both MCP sessions and reports the registry.
    for (session, id) in [(&a, 10), (&b, 11)] {
        let msg = call_tool(
            &client,
            &server.addr,
            session,
            id,
            "list_servers",
            json!({}),
        )
        .await;
        assert!(msg["error"].is_null(), "list_servers failed: {msg}");
        assert!(result_text(&msg).contains("alpha"), "list_servers: {msg}");
        assert!(
            result_text(&msg).contains("active sessions: 0"),
            "list_servers: {msg}"
        );
    }

    // Before any failure, B's debug reports no record.
    let b_before = result_text(&call_tool(&client, &server.addr, &b, 12, "debug", json!({})).await);
    assert!(
        b_before.contains("No SSH MCP failures"),
        "B debug before failure: {b_before}"
    );

    // A fails to open a session on a host that is not registered. The failure is recorded
    // in the store shared by the whole process, so B's debug must show it.
    let failed = call_tool(
        &client,
        &server.addr,
        &a,
        13,
        "open_session",
        json!({"server":"ghost"}),
    )
    .await;
    assert!(
        !failed["error"].is_null(),
        "open_session on unknown host should fail: {failed}"
    );
    let a_debug = result_text(&call_tool(&client, &server.addr, &a, 14, "debug", json!({})).await);
    assert!(
        a_debug.contains("open_session") && a_debug.contains("ghost"),
        "A debug: {a_debug}"
    );
    let b_debug = result_text(&call_tool(&client, &server.addr, &b, 15, "debug", json!({})).await);
    assert!(
        b_debug.contains("open_session") && b_debug.contains("ghost"),
        "B debug did not see A's failure: {b_debug}"
    );

    // Unknown session ids are still rejected from any client, and list_servers still works.
    let bogus = call_tool(
        &client,
        &server.addr,
        &b,
        16,
        "send_command",
        json!({"session_id":"00000000-0000-0000-0000-000000000000","command":"true"}),
    )
    .await;
    assert!(
        !bogus["error"].is_null(),
        "unknown session_id should be rejected: {bogus}"
    );
    let close = call_tool(
        &client,
        &server.addr,
        &b,
        17,
        "close_session",
        json!({"session_id":"00000000-0000-0000-0000-000000000000"}),
    )
    .await;
    assert!(
        !close["error"].is_null() || close["result"]["isError"] == json!(true),
        "close_session of unknown id: {close}"
    );
    let list = call_tool(&client, &server.addr, &a, 18, "list_servers", json!({})).await;
    assert!(
        result_text(&list).contains("alpha"),
        "list_servers after failures: {list}"
    );
}

#[tokio::test]
async fn http_initialize_and_tools_list_without_authorization() {
    let server = start_server("init").await;
    let (_session, names) = handshake(&server.addr).await;
    assert_eq!(names, expected_tools());
}

#[tokio::test]
async fn each_client_gets_its_own_session() {
    let server = start_server("sessions").await;
    let (s1, _) = handshake(&server.addr).await;
    let (s2, _) = handshake(&server.addr).await;
    assert_ne!(s1, s2);
}

#[tokio::test]
async fn healthz_is_ok() {
    let server = start_server("healthz").await;
    let resp = reqwest::get(format!("http://{}/healthz", server.addr))
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "ok");
}

#[test]
fn token_file_option_is_unknown_argument() {
    let out = Command::new(BIN)
        .args([
            "--http",
            &free_addr(),
            "--token-file",
            "/nonexistent/tokens",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown argument --token-file"));
}

#[test]
fn help_describes_both_modes() {
    let out = Command::new(BIN).arg("--help").output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("--http")
            && text.contains("/mcp")
            && text.contains("stdio")
            && !text.contains("--token-file")
    );
}

#[test]
fn stdio_mode_lists_same_tools() {
    let dir = scratch("stdio");
    let settings = settings_file(&dir.0, FAKE_HOST);
    let mut child = Command::new(BIN)
        .env("SSH_SETTINGS_FILE", &settings)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for msg in [
            init_body(),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
        ] {
            writeln!(stdin, "{msg}").unwrap();
        }
    }
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let list = text
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["id"] == 2)
        .expect("tools/list response");
    let mut names: Vec<String> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    names.sort();
    assert_eq!(names, expected_tools());
}

#[tokio::test]
async fn new_client_can_connect_while_the_host_file_is_invalid() {
    let server = start_server("badregistry").await;
    let client = reqwest::Client::new();
    let hosts = server.dir.0.join("hosts.json");
    let valid = fs::read_to_string(&hosts).unwrap();

    fs::write(&hosts, "{").unwrap();
    let session = open_mcp_session(&client, &server.addr).await;
    let broken = call_tool(
        &client,
        &server.addr,
        &session,
        20,
        "list_servers",
        json!({}),
    )
    .await;
    assert!(
        !broken["error"].is_null(),
        "list_servers should report the invalid file: {broken}"
    );

    fs::write(&hosts, valid).unwrap();
    let fixed = call_tool(
        &client,
        &server.addr,
        &session,
        21,
        "list_servers",
        json!({}),
    )
    .await;
    assert!(
        result_text(&fixed).contains("alpha"),
        "list_servers after the fix: {fixed}"
    );
}

// End to end: the real binary over HTTP against the in-process SSH server.

use support::{FakeSsh, Options, Shell};

struct E2e {
    server: Server,
    fake: FakeSsh,
    client: reqwest::Client,
    mcp: String,
    next_id: std::sync::atomic::AtomicU64,
}

async fn start_e2e(name: &str, options: Options) -> E2e {
    let fake = FakeSsh::start(options).await;
    fake.trust_host_key();
    let hosts = format!(
        r#"[{{"name":"fake","destination":"tester@127.0.0.1","port":{},"authentication":{{"type":"password","password":"not-a-real-secret"}}}}]"#,
        fake.addr.port()
    );
    let server = start_server_with(name, &hosts, Some(&fake.home)).await;
    let client = reqwest::Client::new();
    let mcp = open_mcp_session(&client, &server.addr).await;
    E2e {
        server,
        fake,
        client,
        mcp,
        next_id: std::sync::atomic::AtomicU64::new(1000),
    }
}

impl E2e {
    async fn call(&self, tool: &str, arguments: Value) -> Value {
        // Concurrent requests of one MCP session need distinct JSON-RPC ids.
        let id = self
            .next_id
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        call_tool(
            &self.client,
            &self.server.addr,
            &self.mcp,
            id,
            tool,
            arguments,
        )
        .await
    }

    /// Opens an SSH session on the fake server and returns its session_id.
    async fn open(&self) -> String {
        let msg = self.call("open_session", json!({"server":"fake"})).await;
        let text = result_text(&msg);
        text.lines()
            .find_map(|line| line.strip_prefix("session_id: "))
            .unwrap_or_else(|| panic!("no session_id in {text}"))
            .to_owned()
    }

    /// Runs a command; returns the exit code and the output, or the error text.
    async fn run(
        &self,
        session: &str,
        command: &str,
        isolated: bool,
        timeout_secs: u64,
    ) -> Result<(i32, String), String> {
        let msg = self
            .call(
                "send_command",
                json!({"session_id":session,"command":command,"isolated":isolated,"timeout_secs":timeout_secs}),
            )
            .await;
        if let Some(error) = msg["error"]["message"].as_str() {
            return Err(error.to_owned());
        }
        let text = result_text(&msg);
        let (head, output) = text.split_once('\n').unwrap_or((&text, ""));
        let code = head.strip_prefix("exit_code: ").unwrap().parse().unwrap();
        Ok((code, output.to_owned()))
    }
}

#[tokio::test]
async fn e2e_first_command_right_after_open_on_a_slow_profile() {
    for shell in [Shell::Bash, Shell::Dash, Shell::Zsh] {
        let e2e = start_e2e(
            "e2e-slow",
            Options {
                shell,
                profile: "sleep 3".into(),
                ..Options::default()
            },
        )
        .await;
        let started = std::time::Instant::now();
        let session = e2e.open().await;
        assert!(started.elapsed() >= Duration::from_secs(3), "{shell:?}");
        let (code, output) = e2e.run(&session, "echo hello", false, 10).await.unwrap();
        assert_eq!((code, output.as_str()), (0, "hello\n"), "{shell:?}");
    }
}

#[tokio::test]
async fn e2e_one_megabyte_of_output_keeps_head_and_tail() {
    let e2e = start_e2e("e2e-big", Options::default()).await;
    let session = e2e.open().await;
    let (code, output) = e2e.run(&session, "seq 1 200000", false, 60).await.unwrap();
    assert_eq!(code, 0);
    assert!(output.starts_with("1\n2\n"), "head missing");
    assert!(output.ends_with("199999\n200000\n"), "tail missing");
    assert!(output.contains("bytes omitted"), "no notice");
    assert!(output.len() < 70_000, "{} bytes", output.len());
    let (_, isolated) = e2e.run(&session, "seq 1 200000", true, 60).await.unwrap();
    assert!(isolated.starts_with("1\n2\n") && isolated.ends_with("200000\n"));
    assert!(isolated.contains("bytes omitted"));
}

#[tokio::test]
async fn e2e_quotes_tabs_bangs_and_trace_mode() {
    let e2e = start_e2e("e2e-quotes", Options::default()).await;
    let session = e2e.open().await;
    for (command, expected) in [
        (r#"echo "hello!world""#, "hello!world\n"),
        ("printf '%s\\n' \"a\tb\"", "a\tb\n"),
        (r#"echo 'it'\''s' "q\"d" $((2+3))"#, "it's q\"d 5\n"),
        (
            "echo $HOME | tr -d '\\n' | wc -c | tr -d ' '",
            &format!("{}\n", e2e.fake.home.display().to_string().len()),
        ),
    ] {
        for isolated in [false, true] {
            let (code, output) = e2e.run(&session, command, isolated, 10).await.unwrap();
            assert_eq!(
                (code, output.as_str()),
                (0, expected),
                "{command} isolated={isolated}"
            );
        }
    }
    e2e.run(&session, "set -x", false, 10).await.unwrap();
    let (code, output) = e2e.run(&session, "echo traced", false, 10).await.unwrap();
    assert_eq!(code, 0);
    assert!(output.contains("traced"), "{output:?}");
    e2e.run(&session, "set +x", false, 10).await.unwrap();
    let (code, output) = e2e.run(&session, "echo after", false, 10).await.unwrap();
    assert_eq!((code, output.as_str()), (0, "after\n"));
}

#[tokio::test]
async fn e2e_isolated_commands_run_in_parallel() {
    let e2e = start_e2e("e2e-parallel", Options::default()).await;
    let session = e2e.open().await;
    let started = std::time::Instant::now();
    let runs = [
        e2e.run(&session, "sleep 2; echo one", true, 20),
        e2e.run(&session, "sleep 2; echo two", true, 20),
        e2e.run(&session, "sleep 2; echo three", true, 20),
        e2e.run(&session, "sleep 2; echo persistent", false, 20),
    ];
    let results = futures_join_all(runs).await;
    assert!(
        started.elapsed() < Duration::from_millis(3800),
        "{:?}",
        started.elapsed()
    );
    for (result, word) in results
        .into_iter()
        .zip(["one", "two", "three", "persistent"])
    {
        assert_eq!(result.unwrap(), (0, format!("{word}\n")));
    }
}

/// Polls the futures together without an extra crate.
async fn futures_join_all<F: std::future::Future>(futures: [F; 4]) -> Vec<F::Output> {
    let [a, b, c, d] = futures;
    let (a, b, c, d) = tokio::join!(a, b, c, d);
    vec![a, b, c, d]
}

#[tokio::test]
async fn e2e_close_session_during_a_running_command() {
    let e2e = start_e2e("e2e-close", Options::default()).await;
    let session = e2e.open().await;
    let marker = e2e.fake.home.join("finished");
    let command = format!("sleep 5; touch {}", marker.display());
    let run = e2e.run(&session, &command, false, 60);
    let close = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let started = std::time::Instant::now();
        let msg = e2e
            .call("close_session", json!({"session_id": session}))
            .await;
        (msg, started.elapsed())
    };
    let (result, (closed, took)) = tokio::join!(run, close);
    assert!(result_text(&closed).contains("closed"), "{closed}");
    assert!(took < Duration::from_secs(3), "close took {took:?}");
    assert!(result.unwrap_err().contains("closed"));
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(
        !marker.exists(),
        "the command kept running after close_session"
    );
    let listing = result_text(&e2e.call("list_servers", json!({})).await);
    assert!(listing.contains("active sessions: 0"), "{listing}");
}

#[tokio::test]
#[ignore = "takes about a minute; run with --ignored"]
async fn e2e_quiet_command_of_45_seconds_and_an_idle_minute() {
    let e2e = start_e2e("e2e-long", Options::default()).await;
    let session = e2e.open().await;
    for isolated in [false, true] {
        let (code, output) = e2e
            .run(&session, "sleep 45; echo done", isolated, 120)
            .await
            .unwrap();
        assert_eq!(
            (code, output.as_str()),
            (0, "done\n"),
            "isolated={isolated}"
        );
    }
    tokio::time::sleep(Duration::from_secs(60)).await;
    for isolated in [false, true] {
        let (code, output) = e2e.run(&session, "echo alive", isolated, 10).await.unwrap();
        assert_eq!(
            (code, output.as_str()),
            (0, "alive\n"),
            "isolated={isolated}"
        );
    }
}
