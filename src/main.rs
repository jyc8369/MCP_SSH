use std::{
    collections::HashMap,
    env,
    future::Future,
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result};
use chrono::{SecondsFormat, Utc};
use rmcp::{
    ErrorData as McpError, ServerHandler, ServiceExt,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig},
    schemars, tool, tool_handler, tool_router,
    transport::stdio,
};
use russh::{
    client::{self, Handler},
    keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate},
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    sync::{Mutex, RwLock, mpsc, oneshot, watch},
    time::{sleep, timeout, timeout_at},
};
use uuid::Uuid;

mod http;
#[cfg(all(test, unix))]
#[path = "../tests/support/mod.rs"]
mod support;

const MAX_OUTPUT_BYTES: usize = 64 * 1024;
/// Longest line the persistent shell is sent. The terminal cuts a line at 4095 bytes on Linux.
const MAX_LINE_BYTES: usize = 4000;
const HEAD_BYTES: usize = MAX_OUTPUT_BYTES / 2;
const TAIL_BYTES: usize = MAX_OUTPUT_BYTES / 2;
const COMMAND_TIMED_OUT: &str =
    "command timed out; SSH session closed to prevent late output mixing with the next command";
const SESSION_CLOSED: &str = "SSH session was closed while the command was running";
const READY_PREFIX: &str = "__LITE_SSH_READY_";
const COMMAND_PREFIX: &str = "__LITE_SSH_CMD_";
const DEFAULT_COMMAND_TIMEOUT_SECS: u64 = 30;
const MAX_COMMAND_TIMEOUT_SECS: u64 = 300;
const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 1800;

#[derive(Clone)]
struct SshServer {
    tool_router: ToolRouter<Self>,
    servers: Arc<RwLock<HashMap<String, RegisteredServer>>>,
    registry_path: PathBuf,
    sessions: SessionStore,
    last_error: Arc<Mutex<Option<ErrorRecord>>>,
    default_user: Option<String>,
    connect_timeout_secs: u64,
}

/// State shared by every `SshServer` in one process (all HTTP MCP sessions and the stdio server):
/// the SSH session store, the last-failure record and the host registry. Created once in `main`.
#[derive(Clone)]
struct SharedState {
    sessions: SessionStore,
    last_error: Arc<Mutex<Option<ErrorRecord>>>,
    /// The host registry; the last valid one stays active while the file is invalid.
    servers: Arc<RwLock<HashMap<String, RegisteredServer>>>,
}

impl SharedState {
    fn new() -> Self {
        Self {
            sessions: SessionStore(Arc::new(Mutex::new(HashMap::new()))),
            last_error: Arc::new(Mutex::new(None)),
            servers: Arc::new(RwLock::new(HashMap::new())),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
struct ErrorRecord {
    timestamp_utc: String,
    operation: String,
    server: Option<String>,
    session_id: Option<String>,
    detail: String,
}

#[derive(Clone, Debug, Deserialize)]
struct RegisteredServer {
    name: String,
    destination: String,
    #[serde(default)]
    username: Option<String>,
    #[serde(default = "default_port")]
    port: u16,
    authentication: Authentication,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Authentication {
    Password {
        password: String,
    },
    PrivateKey {
        private_key_path: PathBuf,
        #[serde(default)]
        passphrase: Option<String>,
    },
}

impl Authentication {
    fn kind(&self) -> &'static str {
        match self {
            Self::Password { .. } => "password",
            Self::PrivateKey { .. } => "private_key",
        }
    }
}

#[derive(Clone)]
struct SessionStore(Arc<Mutex<HashMap<String, Arc<SessionHandle>>>>);

struct SessionHandle {
    server_name: String,
    /// Queue of the persistent shell; its commands run one at a time.
    command_tx: mpsc::UnboundedSender<SessionCommand>,
    /// The SSH connection; isolated commands open their own channels on it.
    ssh: Arc<client::Handle<HostKeyChecker>>,
    /// Set to true when the session is closed; running commands stop.
    cancel: watch::Sender<bool>,
    /// Number of commands running now.
    running: AtomicUsize,
    last_used: Mutex<tokio::time::Instant>,
}

enum SessionCommand {
    Run {
        command: String,
        timeout_secs: u64,
        reply: oneshot::Sender<std::result::Result<(String, i32), CommandError>>,
    },
    Close,
}

/// Why a command did not produce an exit code.
#[derive(Debug)]
struct CommandError {
    message: String,
    /// Output received before the failure.
    partial: String,
    /// The persistent shell or the connection is gone; the session cannot be used again.
    ends_session: bool,
}

impl CommandError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            partial: String::new(),
            ends_session: false,
        }
    }

    fn fatal(message: impl Into<String>) -> Self {
        Self {
            ends_session: true,
            ..Self::new(message)
        }
    }

    fn with_partial(mut self, partial: String) -> Self {
        self.partial = partial;
        self
    }
}

impl std::fmt::Display for CommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)?;
        if !self.partial.is_empty() {
            write!(f, "\npartial output:\n{}", self.partial)?;
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ServerNameRequest {
    server: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct TrustHostKeyRequest {
    server: String,
    fingerprint: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct SessionRequest {
    session_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct CommandRequest {
    session_id: String,
    command: String,
    timeout_secs: Option<u64>,
    #[serde(default)]
    isolated: bool,
}

/// Algorithm name, fingerprint, verdict and key of the server key seen during a handshake.
type ObservedKey = (String, String, HostKeyStatus, russh::keys::PublicKey);

#[derive(Clone)]
struct HostKeyChecker {
    host: String,
    port: u16,
    known_hosts_path: PathBuf,
    accept_any: bool,
    observed: Arc<Mutex<Option<ObservedKey>>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostKeyStatus {
    Known,
    Unknown,
    Changed,
    /// known_hosts cannot be read or has an invalid entry for this host.
    Unreadable,
}

#[derive(Debug, PartialEq)]
enum TrustOutcome {
    Added,
    AlreadyTrusted,
}

fn trust_host_key_in(
    path: &Path,
    host: &str,
    port: u16,
    key: &russh::keys::PublicKey,
    expected_fingerprint: &str,
) -> Result<TrustOutcome, String> {
    let status = if path.exists() {
        classify_host_key(russh::keys::known_hosts::check_known_hosts_path(
            host, port, key, path,
        ))
    } else {
        HostKeyStatus::Unknown
    };
    match status {
        HostKeyStatus::Known => return Ok(TrustOutcome::AlreadyTrusted),
        HostKeyStatus::Changed => {
            return Err("known_hosts has a different key for this host; refusing".into());
        }
        HostKeyStatus::Unreadable => {
            return Err(
                "known_hosts cannot be read or has an invalid entry for this host; \
                        fix or remove that entry first"
                    .into(),
            );
        }
        HostKeyStatus::Unknown => {}
    }
    let actual = key.fingerprint(russh::keys::HashAlg::Sha256).to_string();
    if actual != expected_fingerprint.trim() {
        return Err(format!("fingerprint mismatch: server presented {actual}"));
    }
    if !path.exists() {
        use std::{fs, fs::OpenOptions};
        let parent = path
            .parent()
            .ok_or_else(|| "known_hosts path has no parent".to_string())?;
        if !parent.exists() {
            let mut directory = fs::DirBuilder::new();
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut directory, 0o700);
            directory.create(parent).map_err(|e| e.to_string())?;
        }
        let mut file = OpenOptions::new();
        file.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut file, 0o600);
        drop(file.open(path).map_err(|e| e.to_string())?);
    }
    russh::keys::known_hosts::learn_known_hosts_path(host, port, key, path)
        .map_err(|e| e.to_string())?;
    Ok(TrustOutcome::Added)
}

fn classify_host_key(result: std::result::Result<bool, russh::keys::Error>) -> HostKeyStatus {
    match result {
        Ok(true) => HostKeyStatus::Known,
        Ok(false) => HostKeyStatus::Unknown,
        Err(russh::keys::Error::KeyChanged { .. }) => HostKeyStatus::Changed,
        Err(_) => HostKeyStatus::Unreadable,
    }
}

/// Host key algorithms recorded for the host in known_hosts, in file order. An RSA key can be
/// offered by the server under any of its signature algorithms.
fn recorded_key_algorithms(
    host: &str,
    port: u16,
    known_hosts_path: &Path,
) -> std::result::Result<Vec<russh::keys::Algorithm>, russh::keys::Error> {
    use russh::keys::{Algorithm, HashAlg};
    let mut algorithms = Vec::new();
    for (_, key) in russh::keys::known_hosts::known_host_keys_path(host, port, known_hosts_path)? {
        let candidates = match key.algorithm() {
            Algorithm::Rsa { .. } => vec![
                Algorithm::Rsa {
                    hash: Some(HashAlg::Sha512),
                },
                Algorithm::Rsa {
                    hash: Some(HashAlg::Sha256),
                },
                Algorithm::Rsa { hash: None },
            ],
            other => vec![other],
        };
        for algorithm in candidates {
            if !algorithms.contains(&algorithm) {
                algorithms.push(algorithm);
            }
        }
    }
    Ok(algorithms)
}

impl Handler for HostKeyChecker {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        let key = server_key.public_key();
        let fingerprint = key.fingerprint(russh::keys::HashAlg::Sha256).to_string();
        let result = russh::keys::known_hosts::check_known_hosts_path(
            &self.host,
            self.port,
            &key,
            &self.known_hosts_path,
        );
        let status = classify_host_key(result);
        *self.observed.lock().await = Some((key.algorithm().to_string(), fingerprint, status, key));
        Ok(self.accept_any || status == HostKeyStatus::Known)
    }
}

/// The environment value wins over the settings file, but an empty one is no value.
fn pick_default_user(from_env: Option<String>, from_file: Option<String>) -> Option<String> {
    let usable = |user: &String| !user.trim().is_empty();
    from_env.filter(usable).or(from_file.filter(usable))
}

/// Process-wide configuration resolved from the settings file and environment variables.
#[derive(Clone)]
struct Config {
    registry_path: PathBuf,
    default_user: Option<String>,
    connect_timeout_secs: u64,
    idle_timeout_secs: u64,
}

impl Config {
    fn load() -> Result<Self> {
        let exe_dir = env::current_exe()
            .ok()
            .and_then(|path| path.parent().map(PathBuf::from))
            .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

        // Settings file: SSH_SETTINGS_FILE, else settings.json beside the executable.
        // Environment variables, when set, take precedence over the file.
        let settings_path = env::var_os("SSH_SETTINGS_FILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| exe_dir.join("settings.json"));
        let settings = load_settings(&settings_path)?;
        let settings_dir = settings_path
            .parent()
            .map(PathBuf::from)
            .unwrap_or_else(|| exe_dir.clone());

        let registry_path = env::var_os("SSH_HOST_FILE")
            .or_else(|| env::var_os("SSH_SERVERS_FILE"))
            .map(PathBuf::from)
            .or_else(|| settings.host_file.map(|path| settings_dir.join(path)))
            .unwrap_or_else(|| exe_dir.join("host.json"));

        Ok(Self {
            registry_path,
            default_user: pick_default_user(env::var("SSH_USER").ok(), settings.default_user),
            connect_timeout_secs: env::var("SSH_CONNECT_TIMEOUT_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .or(settings.connect_timeout_secs)
                .unwrap_or(10)
                .clamp(1, 60),
            idle_timeout_secs: env::var("SSH_IDLE_TIMEOUT_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .or(settings.idle_timeout_secs)
                .unwrap_or(DEFAULT_IDLE_TIMEOUT_SECS)
                .clamp(30, 86_400),
        })
    }
}

#[tool_router]
impl SshServer {
    /// Builds one handler. The session store, failure record and host registry come from
    /// `shared`, so every handler in the process sees the same SSH sessions, `debug` record and
    /// registry. The registry is reloaded on each list_servers/open_session call.
    fn new(shared: &SharedState, config: &Config) -> Self {
        Self {
            tool_router: Self::tool_router(),
            servers: shared.servers.clone(),
            registry_path: config.registry_path.clone(),
            sessions: shared.sessions.clone(),
            last_error: shared.last_error.clone(),
            default_user: config.default_user.clone(),
            connect_timeout_secs: config.connect_timeout_secs,
        }
    }

    async fn reload_registry(&self) -> Result<()> {
        let servers = load_registry(&self.registry_path)?;
        *self.servers.write().await = servers;
        Ok(())
    }

    async fn record_error(
        &self,
        operation: &str,
        server: Option<&str>,
        session_id: Option<&str>,
        detail: String,
    ) {
        *self.last_error.lock().await = Some(ErrorRecord {
            timestamp_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            operation: operation.to_owned(),
            server: server.map(str::to_owned),
            session_id: session_id.map(str::to_owned),
            detail: truncate(&detail),
        });
    }

    async fn capture_failure<T, F>(
        &self,
        operation: &str,
        server: Option<&str>,
        session_id: Option<&str>,
        future: F,
    ) -> Result<T, McpError>
    where
        F: Future<Output = Result<T, McpError>>,
    {
        let result = future.await;
        if let Err(error) = &result {
            self.record_error(operation, server, session_id, error.to_string())
                .await;
        }
        result
    }

    #[tool(
        name = "list_servers",
        description = "Reload host.json and list the currently registered SSH servers."
    )]
    async fn list_servers(&self) -> Result<CallToolResult, McpError> {
        self.capture_failure("list_servers", None, None, async {
            self.reload_registry().await.map_err(|error| {
                McpError::internal_error(
                    format!("failed to reload SSH host configuration: {error:#}"),
                    None,
                )
            })?;
            let mut servers: Vec<_> = self.servers.read().await.values().cloned().collect();
            servers.sort_by(|a, b| a.name.cmp(&b.name));
            let sessions: Vec<_> = self.sessions.0.lock().await.values().cloned().collect();
            let mut lines = Vec::new();
            for server in servers {
                let mut active = 0;
                for session in &sessions {
                    if session.server_name == server.name && !session.command_tx.is_closed() {
                        active += 1;
                    }
                }
                let label = server
                    .description
                    .as_deref()
                    .filter(|s| !s.eq_ignore_ascii_case("none"))
                    .unwrap_or(&server.destination);
                lines.push(format!(
                    "{} — {}:{}; auth={}; active sessions: {}",
                    server.name,
                    label,
                    server.port,
                    server.authentication.kind(),
                    active
                ));
            }
            if lines.is_empty() {
                lines.push(
                    "No SSH servers are registered. Add hosts to host.json beside the MCP executable."
                        .into(),
                );
            }
            Ok(CallToolResult::success(vec![ContentBlock::text(
                lines.join("\n"),
            )]))
        })
        .await
    }

    #[tool(
        name = "debug",
        description = "Return the most recent SSH MCP failure with its UTC timestamp, operation, server/session context, and detailed error. Call this after any failed SSH tool response. This record is kept in memory until another failure or MCP process exit."
    )]
    async fn debug(&self) -> CallToolResult {
        match self.last_error.lock().await.clone() {
            Some(record) => CallToolResult::success(vec![ContentBlock::text(
                serde_json::to_string_pretty(&record)
                    .unwrap_or_else(|_| "Could not serialize the last SSH error.".to_owned()),
            )]),
            None => CallToolResult::success(vec![ContentBlock::text(
                "No SSH MCP failures have been recorded since this process started.",
            )]),
        }
    }

    #[tool(
        name = "open_session",
        description = "Reload host.json, then authenticate to the selected server and keep an interactive shell alive. Returns a session_id."
    )]
    async fn open_session(
        &self,
        Parameters(input): Parameters<ServerNameRequest>,
    ) -> Result<CallToolResult, McpError> {
        self.capture_failure("open_session", Some(&input.server), None, async {
            self.reload_registry().await.map_err(|error| {
                McpError::internal_error(
                    format!("failed to reload SSH host configuration: {error:#}"),
                    None,
                )
            })?;
            let server = self
                .servers
                .read()
                .await
                .get(&input.server)
                .cloned()
                .ok_or_else(|| {
                    McpError::invalid_params("server is not registered; call list_servers", None)
                })?;
            let username = server
                .username
                .clone()
                .or_else(|| {
                    server
                        .destination
                        .split_once('@')
                        .and_then(|(user, _)| (!user.is_empty()).then(|| user.to_owned()))
                })
                .or_else(|| self.default_user.clone())
                .ok_or_else(|| {
                    McpError::invalid_params(
                        "set username in the server JSON or use destination as username@host",
                        None,
                    )
                })?;
            let host = server
                .destination
                .split_once('@')
                .map_or(server.destination.as_str(), |(_, host)| host)
                .to_owned();
            validate_host(&host).map_err(|e| McpError::invalid_params(e, None))?;
            let (session_handle, mut channel) = timeout(
                Duration::from_secs(self.connect_timeout_secs + 15),
                connect_server(
                    &host,
                    &username,
                    server.port,
                    &server.authentication,
                    known_hosts_path(),
                ),
            )
            .await
            .map_err(|_| McpError::internal_error("SSH connection timed out", None))?
            .map_err(|error| McpError::internal_error(error, None))?;

            start_shell(
                &mut channel,
                Duration::from_secs(self.connect_timeout_secs + 5),
            )
            .await
            .map_err(|error| McpError::internal_error(error, None))?;

            let handle = spawn_session(server.name.clone(), session_handle, channel);
            let session_id = Uuid::new_v4().to_string();
            self.sessions
                .0
                .lock()
                .await
                .insert(session_id.clone(), handle);
            Ok(CallToolResult::success(vec![ContentBlock::text(format!(
                "session_id: {session_id}\nserver: {}\nAuthenticated persistent SSH shell is open.",
                server.name
            ))]))
        })
        .await
    }

    #[tool(
        name = "trust_host_key",
        description = "Adds a server's SSH host key to known_hosts only if its SHA256 fingerprint exactly matches `fingerprint`. Pass only a fingerprint the user verified on the server or through another trusted channel; copying the value from an open_session error is not verification. Refuses changed keys."
    )]
    async fn trust_host_key(
        &self,
        Parameters(input): Parameters<TrustHostKeyRequest>,
    ) -> Result<CallToolResult, McpError> {
        self.capture_failure("trust_host_key", Some(&input.server), None, async {
            self.reload_registry().await.map_err(|error| {
                McpError::internal_error(
                    format!("failed to reload SSH host configuration: {error:#}"),
                    None,
                )
            })?;
            let server = self
                .servers
                .read()
                .await
                .get(&input.server)
                .cloned()
                .ok_or_else(|| {
                    McpError::invalid_params("server is not registered; call list_servers", None)
                })?;
            let destination = server
                .destination
                .split_once('@')
                .map_or(server.destination.as_str(), |(_, host)| host)
                .to_owned();
            validate_host(&destination).map_err(|e| McpError::invalid_params(e, None))?;
            let known_hosts_path = known_hosts_path();
            let observed = Arc::new(Mutex::new(None));
            let config = client_config(Vec::new());
            let handle = timeout(
                Duration::from_secs(self.connect_timeout_secs),
                client::connect(
                    config,
                    (destination.as_str(), server.port),
                    HostKeyChecker {
                        host: destination.clone(),
                        port: server.port,
                        known_hosts_path: known_hosts_path.clone(),
                        accept_any: true,
                        observed: observed.clone(),
                    },
                ),
            )
            .await
            .map_err(|_| McpError::internal_error("SSH connection timed out", None))?
            .map_err(|e| McpError::internal_error(format!("SSH handshake failed: {e}"), None))?;
            let _ = handle
                .disconnect(russh::Disconnect::ByApplication, "host key observed", "en")
                .await;
            drop(handle);
            let key = observed
                .lock()
                .await
                .take()
                .map(|(_, _, _, key)| key)
                .ok_or_else(|| {
                    McpError::internal_error(
                        "SSH handshake completed without observing a host key",
                        None,
                    )
                })?;
            let fingerprint = key.fingerprint(russh::keys::HashAlg::Sha256).to_string();
            match trust_host_key_in(
                &known_hosts_path,
                &destination,
                server.port,
                &key,
                &input.fingerprint,
            )
            .map_err(|msg| McpError::internal_error(msg, None))?
            {
                TrustOutcome::Added => {
                    Ok(CallToolResult::success(vec![ContentBlock::text(format!(
                        "Added {} key for {} ({}) to known_hosts",
                        key.algorithm(),
                        input.server,
                        fingerprint
                    ))]))
                }
                TrustOutcome::AlreadyTrusted => {
                    Ok(CallToolResult::success(vec![ContentBlock::text(format!(
                        "Host key for {} is already trusted",
                        input.server
                    ))]))
                }
            }
        })
        .await
    }

    #[tool(
        name = "send_command",
        description = "Run one command on an open SSH session. isolated=false (default) types it into the session's persistent shell: cd and exported variables persist between calls, commands run one at a time, stdin is empty, and the command must be one line of about 3900 bytes at most without control characters except tab. isolated=true runs it on its own channel of the same connection, without a terminal and with stdin closed, through the user's login shell (`-lc`), so PATH matches an interactive login. It starts in the home directory, does not see cd or exported variables of the persistent shell and changes nothing there. Isolated commands may run in parallel, also next to the persistent shell. If the server refuses another channel, the call fails with an error. On timeout the isolated channel is closed and the remote process is asked to stop, but it may still run; the error carries the partial output. A timeout of the persistent shell closes the session. For Proxmox container commands use `pct exec <CTID> -- <command>` with isolated=true; do not use interactive `pct enter`. Output over 64 KB keeps the first and last 32 KB with a notice. Jobs left running in the background (with &) can print into later results of the persistent shell."
    )]
    async fn send_command(
        &self,
        Parameters(input): Parameters<CommandRequest>,
    ) -> Result<CallToolResult, McpError> {
        let session_id = input.session_id.clone();
        self.capture_failure("send_command", None, Some(&session_id), async {
            let handle = self.get_session(&input.session_id).await?;
            let command = input.command.trim();
            if command.is_empty() || command.contains('\n') || command.contains('\r') {
                return Err(McpError::invalid_params(
                    "command must be non-empty and contain only one line",
                    None,
                ));
            }
            if !input.isolated && command.chars().any(|c| c.is_control() && c != '\t') {
                return Err(McpError::invalid_params(
                    "the persistent shell takes no control characters except tab; \
                     remove them or use isolated=true",
                    None,
                ));
            }
            let timeout_secs = input
                .timeout_secs
                .unwrap_or(DEFAULT_COMMAND_TIMEOUT_SECS)
                .clamp(1, MAX_COMMAND_TIMEOUT_SECS);
            *handle.last_used.lock().await = tokio::time::Instant::now();
            let running = RunningCommand::start(&handle.running);
            let result = if input.isolated {
                run_isolated(
                    &handle.ssh,
                    command,
                    timeout_secs,
                    handle.cancel.subscribe(),
                )
                .await
            } else {
                let (reply, response) = oneshot::channel();
                match handle.command_tx.send(SessionCommand::Run {
                    command: command.to_owned(),
                    timeout_secs,
                    reply,
                }) {
                    Ok(()) => response.await.unwrap_or_else(|_| {
                        Err(CommandError::fatal(
                            "SSH session closed before the command completed",
                        ))
                    }),
                    Err(_) => Err(CommandError::fatal(
                        "SSH session has ended; open a new session",
                    )),
                }
            };
            drop(running);
            let (output, exit_code) = match result {
                Ok(result) => result,
                Err(error) => {
                    // The session cannot be used again; drop it now instead of waiting for the
                    // idle reaper.
                    if error.ends_session {
                        self.sessions.0.lock().await.remove(&input.session_id);
                    }
                    return Err(McpError::internal_error(error.to_string(), None));
                }
            };
            *handle.last_used.lock().await = tokio::time::Instant::now();
            if exit_code != 0 {
                self.record_error(
                    "send_command",
                    Some(&handle.server_name),
                    Some(&input.session_id),
                    format!(
                        "Remote command returned exit code {exit_code}. Output:\n{}",
                        truncate(&output)
                    ),
                )
                .await;
            }
            Ok(CallToolResult::success(vec![ContentBlock::text(format!(
                "exit_code: {exit_code}\n{output}"
            ))]))
        })
        .await
    }

    #[tool(
        name = "close_session",
        description = "Close a persistent SSH shell session."
    )]
    async fn close_session(
        &self,
        Parameters(input): Parameters<SessionRequest>,
    ) -> Result<CallToolResult, McpError> {
        self.capture_failure("close_session", None, Some(&input.session_id), async {
            let handle = self
                .sessions
                .0
                .lock()
                .await
                .remove(&input.session_id)
                .ok_or_else(|| McpError::invalid_params("unknown session_id", None))?;
            close_session_handle(&handle).await;
            Ok(CallToolResult::success(vec![ContentBlock::text(
                "SSH session closed.".to_owned(),
            )]))
        })
        .await
    }
}

impl SshServer {
    async fn get_session(&self, id: &str) -> Result<Arc<SessionHandle>, McpError> {
        let mut sessions = self.sessions.0.lock().await;
        // A session whose shell has ended cannot be used again.
        if sessions.get(id).is_some_and(|s| s.command_tx.is_closed()) {
            sessions.remove(id);
        }
        sessions.get(id).cloned().ok_or_else(|| {
            McpError::invalid_params("unknown or expired session_id; open a session first", None)
        })
    }
}

/// A quiet command or an idle session must not drop the connection, so there is no inactivity
/// limit; keepalives detect a connection that is really gone.
fn client_config(recorded_keys: Vec<russh::keys::Algorithm>) -> Arc<client::Config> {
    let mut config = client::Config::default();
    if !recorded_keys.is_empty() {
        // Ask for the key types the user has already verified first, as OpenSSH does.
        let mut keys = recorded_keys;
        for algorithm in client::Config::default().preferred.key.iter() {
            if !keys.contains(algorithm) {
                keys.push(algorithm.clone());
            }
        }
        config.preferred.key = keys.into();
    }
    config.inactivity_timeout = None;
    config.keepalive_interval = Some(Duration::from_secs(15));
    config.keepalive_max = 3;
    Arc::new(config)
}

async fn connect_server(
    host: &str,
    username: &str,
    port: u16,
    authentication: &Authentication,
    known_hosts_path: PathBuf,
) -> std::result::Result<
    (
        client::Handle<HostKeyChecker>,
        russh::ChannelStream<client::Msg>,
    ),
    String,
> {
    let recorded_keys = recorded_key_algorithms(host, port, &known_hosts_path)
        .map_err(|e| format!("known_hosts could not be read for {host}: {e}"))?;
    let config = client_config(recorded_keys);
    let handler = HostKeyChecker {
        host: host.to_owned(),
        port,
        known_hosts_path,
        accept_any: false,
        observed: Arc::new(Mutex::new(None)),
    };
    let observed = handler.observed.clone();
    let mut handle = client::connect(config, (host, port), handler)
        .await
        .map_err(|e| {
            let key = observed.try_lock().ok().and_then(|guard| guard.clone());
            match key {
                Some((algorithm, fingerprint, HostKeyStatus::Unknown, _)) => format!("SSH handshake or host-key verification failed: Unknown server key ({algorithm} {fingerprint}). Verify this fingerprint out-of-band, then call trust_host_key."),
                Some((_, _, HostKeyStatus::Unreadable, _)) => format!("SSH handshake or host-key verification failed: known_hosts has an invalid entry for {host}; fix or remove it."),
                Some((_, _, HostKeyStatus::Changed, _)) => format!("SSH handshake or host-key verification failed: Server key CHANGED for {host}; refusing (possible attack)."),
                _ => format!("SSH handshake or host-key verification failed: {e}"),
            }
        })?;
    let auth_result = match authentication {
        Authentication::Password { password } => handle
            .authenticate_password(username, password)
            .await
            .map_err(|_| {
                "SSH password authentication failed; verify username and password".to_owned()
            })?,
        Authentication::PrivateKey {
            private_key_path,
            passphrase,
        } => {
            let key = russh::keys::load_secret_key(private_key_path, passphrase.as_deref())
                .map_err(|_| {
                    format!(
                        "could not load private key at {}",
                        private_key_path.display()
                    )
                })?;
            let hash = handle
                .best_supported_rsa_hash()
                .await
                .map_err(|e| format!("could not negotiate SSH key algorithm: {e}"))?
                .flatten();
            handle
                .authenticate_publickey(username, PrivateKeyWithHashAlg::new(Arc::new(key), hash))
                .await
                .map_err(|_| "SSH private-key authentication failed".to_owned())?
        }
    };
    if !auth_result.success() {
        return Err("SSH server rejected the configured credentials".into());
    }
    let channel = handle
        .channel_open_session()
        .await
        .map_err(|e| format!("could not open SSH channel: {e}"))?;
    channel
        .request_pty(true, "xterm", 120, 40, 0, 0, &[])
        .await
        .map_err(|e| format!("could not request remote terminal: {e}"))?;
    channel
        .request_shell(true)
        .await
        .map_err(|e| format!("could not start remote shell: {e}"))?;
    Ok((handle, channel.into_stream()))
}

/// Prepares a freshly started remote shell and returns once it has run the setup line, so the
/// first command can be sent at once. The marker is assembled by the remote shell and the typed
/// line never contains it whole, so the terminal echo of that line cannot be mistaken for it.
async fn start_shell(
    channel: &mut (impl AsyncRead + tokio::io::AsyncWrite + Unpin),
    wait: Duration,
) -> std::result::Result<(), String> {
    let id = Uuid::new_v4().simple().to_string();
    let setup = format!(
        "export TERM=dumb; PS1=; PS2=; PROMPT=; unset PROMPT_COMMAND; set +m; \
         if [ -n \"$BASH_VERSION\" ]; then set +o emacs +o vi +H; elif [ -n \"$ZSH_VERSION\" ]; then unsetopt zle banghist prompt_cr prompt_sp; __LITE_SSH_EVAL=eval; fi; \
         stty -echo 2>/dev/null; printf '\\n%s%s\\n' {READY_PREFIX} {id}__\n"
    );
    async {
        channel.write_all(setup.as_bytes()).await?;
        channel.flush().await
    }
    .await
    .map_err(|e| format!("could not initialize remote shell: {e}"))?;
    let ready = format!("{READY_PREFIX}{id}__");
    let (_never_cancelled, cancel) = watch::channel(false);
    read_until_marker(
        channel,
        ready.as_bytes(),
        false,
        tokio::time::Instant::now() + wait,
        cancel,
    )
    .await
    .map(|_| ())
    .map_err(|e| e.message)
}

/// Stops running commands of the session, ends its shell and drops the SSH connection.
async fn close_session_handle(handle: &SessionHandle) {
    let _ = handle.cancel.send(true);
    let _ = handle.command_tx.send(SessionCommand::Close);
    // Let running commands tell the server to stop their processes before the connection goes.
    for _ in 0..50 {
        if handle.running.load(Ordering::SeqCst) == 0 {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    let _ = timeout(
        Duration::from_secs(2),
        handle
            .ssh
            .disconnect(russh::Disconnect::ByApplication, "session closed", "en"),
    )
    .await;
}

/// Starts the task that serves the persistent shell and returns the handle of the session.
fn spawn_session(
    server_name: String,
    ssh: client::Handle<HostKeyChecker>,
    channel: russh::ChannelStream<client::Msg>,
) -> Arc<SessionHandle> {
    let (command_tx, command_rx) = mpsc::unbounded_channel();
    let (cancel, cancel_rx) = watch::channel(false);
    let ssh = Arc::new(ssh);
    tokio::spawn(run_session(ssh.clone(), channel, command_rx, cancel_rx));
    Arc::new(SessionHandle {
        server_name,
        command_tx,
        ssh,
        cancel,
        running: AtomicUsize::new(0),
        last_used: Mutex::new(tokio::time::Instant::now()),
    })
}

/// Counts a running command for as long as it lives.
struct RunningCommand<'a>(&'a AtomicUsize);

impl<'a> RunningCommand<'a> {
    fn start(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(counter)
    }
}

impl Drop for RunningCommand<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn run_session<H: Handler<Error = russh::Error>>(
    ssh_handle: Arc<client::Handle<H>>,
    channel: impl AsyncRead + tokio::io::AsyncWrite + Unpin,
    command_rx: mpsc::UnboundedReceiver<SessionCommand>,
    cancel: watch::Receiver<bool>,
) {
    let _keep_ssh_alive = ssh_handle;
    run_commands(channel, command_rx, cancel).await;
}

/// The shell command that prints the end marker followed by the exit status of the command
/// before it. The marker is assembled by the shell, so the terminal echo of this text never
/// contains it whole.
fn end_marker_command(id: &str) -> String {
    format!("printf '\\n%s%s:%s\\n' {COMMAND_PREFIX} {id}__ \"$?\"")
}

/// Single-quotes text for a POSIX shell.
fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// The one line typed into the persistent shell for a command. The command is a quoted argument
/// of `eval` (called through `command`, so that a syntax error in the command ends only the eval
/// and not the rest of the line in dash; zsh has no `command eval`, so the setup line selects the
/// plain one there), so the typed text has no history expansion, no completion and no stray framing,
/// and it still runs in the current shell, where cd and exports persist. Its stdin is /dev/null,
/// so a command that reads input cannot consume the framing that follows it. A line the terminal
/// could cut is refused: a cut line would leave the quote open and never run a partial command.
fn persistent_line(command: &str, id: &str) -> std::result::Result<String, CommandError> {
    let line = format!(
        "${{__LITE_SSH_EVAL:-command eval}} {} </dev/null; {}\n",
        shell_quote(command),
        end_marker_command(id)
    );
    if line.len() > MAX_LINE_BYTES {
        return Err(CommandError::new(format!(
            "command is too long for the persistent shell ({} of {MAX_LINE_BYTES} bytes after quoting); \
             use isolated=true or put the commands in a script on the server",
            line.len()
        )));
    }
    Ok(line)
}

/// Runs queued commands one at a time on an already initialized remote shell.
async fn run_commands(
    mut channel: impl AsyncRead + tokio::io::AsyncWrite + Unpin,
    mut command_rx: mpsc::UnboundedReceiver<SessionCommand>,
    cancel: watch::Receiver<bool>,
) {
    let mut idle_read = [0_u8; 4096];
    loop {
        // While no command runs, watch the channel: the end of the shell ends the session, and
        // stray output is dropped instead of being mixed into the next result.
        let message = tokio::select! {
            message = command_rx.recv() => message,
            read = channel.read(&mut idle_read) => match read {
                Ok(0) | Err(_) => break,
                Ok(_) => continue,
            },
        };
        let Some(message) = message else { break };
        match message {
            SessionCommand::Close => break,
            SessionCommand::Run {
                command,
                timeout_secs,
                reply,
            } => {
                let id = Uuid::new_v4().simple().to_string();
                let marker = format!("{COMMAND_PREFIX}{id}__");
                let line = match persistent_line(&command, &id) {
                    Ok(line) => line,
                    Err(error) => {
                        let _ = reply.send(Err(error));
                        continue;
                    }
                };
                let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
                let result: std::result::Result<(String, i32), CommandError> = async {
                    // The write is bounded by the command timeout too: a stalled connection
                    // must not hang the session.
                    timeout_at(deadline, async {
                        channel.write_all(line.as_bytes()).await?;
                        channel.flush().await
                    })
                    .await
                    .map_err(|_| CommandError::fatal(COMMAND_TIMED_OUT))?
                    .map_err(|e| CommandError::fatal(format!("failed to send command: {e}")))?;
                    let (output, exit_code) = read_until_marker(
                        &mut channel,
                        marker.as_bytes(),
                        true,
                        deadline,
                        cancel.clone(),
                    )
                    .await?;
                    // The framing printed a line break before the marker; it is not output.
                    let mut text = output.into_text();
                    if text.ends_with('\n') {
                        text.pop();
                    }
                    Ok((text, exit_code.unwrap_or(-1)))
                }
                .await;
                let ends_session = result.as_ref().err().is_some_and(|e| e.ends_session);
                let _ = reply.send(result);
                if ends_session {
                    break;
                }
            }
        }
    }
    let _ = channel.shutdown().await;
}

/// Runs one command on its own exec channel of the SSH connection: no terminal, stdin closed,
/// the real exit status. The command goes through the user's login shell (`-lc`), so PATH is the
/// same as in an interactive login; it starts in the home directory and shares nothing with the
/// persistent shell.
async fn run_isolated(
    ssh: &client::Handle<HostKeyChecker>,
    command: &str,
    timeout_secs: u64,
    mut cancel: watch::Receiver<bool>,
) -> std::result::Result<(String, i32), CommandError> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
    let mut channel = ssh.channel_open_session().await.map_err(|e| {
        if ssh.is_closed() {
            CommandError::fatal(format!("SSH connection is closed: {e}"))
        } else {
            CommandError::new(format!(
                "the server refused another channel for an isolated command ({e}); \
                 use isolated=false or close other commands first"
            ))
        }
    })?;
    let line = format!("exec \"$SHELL\" -lc {}", shell_quote(command));
    async {
        channel.exec(true, line).await?;
        channel.eof().await
    }
    .await
    .map_err(|e| CommandError::new(format!("could not start the isolated command: {e}")))?;

    let mut output = OutputCollector::default();
    let mut status = None;
    loop {
        let message = tokio::select! {
            biased;
            () = cancelled(&mut cancel) => {
                let _ = channel.signal(russh::Sig::TERM).await;
                let _ = channel.close().await;
                return Err(CommandError::fatal(format!(
                    "{SESSION_CLOSED}; the remote process was asked to stop and may still be running"
                ))
                .with_partial(output.into_text()));
            }
            message = timeout_at(deadline, channel.wait()) => message,
        };
        match message {
            Err(_) => {
                // Ask the remote process to stop and give up the channel. A process that
                // ignores the signal, or a child it started, may keep running.
                let _ = channel.signal(russh::Sig::TERM).await;
                let _ = channel.close().await;
                return Err(CommandError::new(format!(
                    "command timed out after {timeout_secs} s; the isolated channel was closed \
                     and the remote process may still be running"
                ))
                .with_partial(output.into_text()));
            }
            Ok(None) | Ok(Some(russh::ChannelMsg::Close)) => break,
            Ok(Some(russh::ChannelMsg::Data { data }))
            | Ok(Some(russh::ChannelMsg::ExtendedData { data, .. })) => output.push(&data),
            Ok(Some(russh::ChannelMsg::ExitStatus { exit_status })) => {
                status = Some(exit_status as i32);
            }
            Ok(Some(russh::ChannelMsg::ExitSignal { signal_name, .. })) => {
                status = Some(128 + signal_number(&signal_name));
            }
            Ok(Some(_)) => {}
        }
    }
    match status {
        Some(code) => Ok((output.into_text(), code)),
        None => Err(CommandError::new(
            "the isolated command ended without an exit status; the connection may have been lost",
        )
        .with_partial(output.into_text())),
    }
}

/// Signal number a shell reports for a process killed by `signal` (128 + number).
fn signal_number(signal: &russh::Sig) -> i32 {
    use russh::Sig;
    match signal {
        Sig::HUP => 1,
        Sig::INT => 2,
        Sig::QUIT => 3,
        Sig::ILL => 4,
        Sig::ABRT => 6,
        Sig::FPE => 8,
        Sig::KILL => 9,
        Sig::USR1 => 10,
        Sig::SEGV => 11,
        Sig::PIPE => 13,
        Sig::ALRM => 14,
        Sig::TERM => 15,
        Sig::Custom(_) => 0,
    }
}

/// Result of looking for a complete marker line in a buffer.
#[derive(Debug, PartialEq, Eq)]
enum MarkerScan {
    /// The marker line starts at `start` and the next line begins at `end`.
    Found {
        start: usize,
        end: usize,
        status: Option<i32>,
    },
    /// The marker may still arrive; its text starts at this offset.
    Pending(usize),
    Absent,
}

/// Finds `marker` followed by a newline (`\n` or `\r\n`), or with `with_status` by `:<digits>`
/// and a newline. Any other occurrence of the marker, such as inside echoed text, is skipped.
fn scan_marker(buffer: &[u8], marker: &[u8], with_status: bool) -> MarkerScan {
    let mut from = 0;
    while let Some(offset) = find_subslice(&buffer[from..], marker) {
        let start = from + offset;
        let after = start + marker.len();
        match match_marker_tail(&buffer[after..], with_status) {
            MarkerTail::Complete { len, status } => {
                return MarkerScan::Found {
                    start,
                    end: after + len,
                    status,
                };
            }
            MarkerTail::Incomplete => return MarkerScan::Pending(start),
            MarkerTail::Mismatch => from = start + 1,
        }
    }
    MarkerScan::Absent
}

enum MarkerTail {
    Complete { len: usize, status: Option<i32> },
    Incomplete,
    Mismatch,
}

fn match_marker_tail(tail: &[u8], with_status: bool) -> MarkerTail {
    let mut at = 0;
    let mut status = None;
    if with_status {
        match tail.first() {
            None => return MarkerTail::Incomplete,
            Some(b':') => at = 1,
            Some(_) => return MarkerTail::Mismatch,
        }
        let digits = tail[at..].iter().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 {
            return if at >= tail.len() {
                MarkerTail::Incomplete
            } else {
                MarkerTail::Mismatch
            };
        }
        status = std::str::from_utf8(&tail[at..at + digits])
            .ok()
            .and_then(|digits| digits.parse::<i32>().ok());
        if status.is_none() {
            return MarkerTail::Mismatch;
        }
        at += digits;
    }
    if tail.get(at) == Some(&b'\r') {
        at += 1;
    }
    match tail.get(at) {
        Some(b'\n') => MarkerTail::Complete {
            len: at + 1,
            status,
        },
        None => MarkerTail::Incomplete,
        Some(_) => MarkerTail::Mismatch,
    }
}

/// Completes when the session is closed. Never completes if nobody can close it any more.
async fn cancelled(cancel: &mut watch::Receiver<bool>) {
    if cancel.wait_for(|closed| *closed).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Output of one command, bounded: the first and the last part are kept and the bytes between
/// them are only counted.
#[derive(Default)]
struct OutputCollector {
    head: Vec<u8>,
    tail: Vec<u8>,
    omitted: usize,
}

impl OutputCollector {
    fn push(&mut self, bytes: &[u8]) {
        let into_head = HEAD_BYTES.saturating_sub(self.head.len()).min(bytes.len());
        self.head.extend_from_slice(&bytes[..into_head]);
        self.tail.extend_from_slice(&bytes[into_head..]);
        if self.tail.len() > TAIL_BYTES * 2 {
            let drop = self.tail.len() - TAIL_BYTES;
            self.tail.drain(..drop);
            self.omitted += drop;
        }
    }

    fn take_text(&mut self) -> String {
        std::mem::take(self).into_text()
    }

    /// The kept text with a notice for the omitted bytes between head and tail.
    fn into_text(mut self) -> String {
        if self.tail.len() > TAIL_BYTES {
            let drop = self.tail.len() - TAIL_BYTES;
            self.tail.drain(..drop);
            self.omitted += drop;
        }
        if self.omitted == 0 {
            self.head.append(&mut self.tail);
            return clean_output(&self.head, false);
        }
        format!(
            "{}\n[... {} bytes omitted ...]\n{}",
            clean_output(&self.head, false),
            self.omitted,
            clean_output(&self.tail, true)
        )
    }
}

/// Reads until the marker line is complete; returns the collected output and the exit status.
/// Only the newest bytes are searched for the marker, so the cost is linear in the output size.
async fn read_until_marker<R: AsyncRead + Unpin>(
    reader: &mut R,
    marker: &[u8],
    with_status: bool,
    deadline: tokio::time::Instant,
    mut cancel: watch::Receiver<bool>,
) -> std::result::Result<(OutputCollector, Option<i32>), CommandError> {
    // A marker line is at most the marker, a colon, a status and a line break.
    let keep = marker.len() + 16;
    let mut output = OutputCollector::default();
    let mut window: Vec<u8> = Vec::new();
    let mut chunk = [0_u8; 8192];
    loop {
        let read = tokio::select! {
            biased;
            () = cancelled(&mut cancel) => {
                return Err(CommandError::fatal(SESSION_CLOSED).with_partial(output.take_text()));
            }
            read = timeout_at(deadline, reader.read(&mut chunk)) => read
                .map_err(|_| CommandError::fatal(COMMAND_TIMED_OUT).with_partial(output.take_text()))?
                .map_err(|e| CommandError::fatal(format!("failed to read SSH channel: {e}")))?,
        };
        if read == 0 {
            return Err(CommandError::fatal("remote shell closed the SSH channel")
                .with_partial(output.take_text()));
        }
        window.extend_from_slice(&chunk[..read]);
        match scan_marker(&window, marker, with_status) {
            MarkerScan::Found { start, status, .. } => {
                output.push(&window[..start]);
                return Ok((output, status));
            }
            MarkerScan::Pending(start) => {
                output.push(&window[..start]);
                window.drain(..start);
            }
            MarkerScan::Absent => {
                let settled = window.len().saturating_sub(keep);
                output.push(&window[..settled]);
                window.drain(..settled);
            }
        }
    }
}

fn validate_host(host: &str) -> std::result::Result<(), String> {
    if host.trim().is_empty()
        || host.starts_with('-')
        || host.chars().any(|c| c.is_control() || c.is_whitespace())
        || host.contains('/')
        || host.contains('\\')
        || host.contains('@')
    {
        return Err("destination must be a hostname or IP address, not an OpenSSH config alias or user@host".into());
    }
    Ok(())
}

#[derive(Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Settings {
    /// Host registry path. Relative paths are resolved from the settings file's directory.
    host_file: Option<PathBuf>,
    default_user: Option<String>,
    connect_timeout_secs: Option<u64>,
    idle_timeout_secs: Option<u64>,
}

/// Reads the settings file. A missing file means no settings; an invalid file is an error.
fn load_settings(path: &std::path::Path) -> Result<Settings> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text)
            .with_context(|| format!("invalid settings file {}", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
        Err(error) => Err(error).with_context(|| format!("cannot read {}", path.display())),
    }
}

/// The registry holds credentials. Refuse to use it when group or others can access it.
#[cfg(unix)]
fn check_registry_permissions(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)
        .with_context(|| format!("failed to inspect {}", path.display()))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        anyhow::bail!(
            "{} is accessible by group or others (mode {:03o}); run chmod 600 on it",
            path.display(),
            mode & 0o777
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_registry_permissions(_path: &std::path::Path) -> Result<()> {
    Ok(())
}

fn load_registry(path: &std::path::Path) -> Result<HashMap<String, RegisteredServer>> {
    if !path.exists() {
        return Ok(HashMap::new());
    }
    check_registry_permissions(path)?;
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let entries = parse_registry(&raw).with_context(|| format!("invalid {}", path.display()))?;
    validate_registry(entries)
}

/// Reads the registry text: a single host object, an array of hosts, or an object with a
/// `hosts` array. Errors name the entry and the field but never repeat a value from the file,
/// because the file holds credentials.
fn parse_registry(raw: &str) -> Result<Vec<RegisteredServer>> {
    let value: serde_json::Value = serde_json::from_str(raw).context("not valid JSON")?;
    let entries = match value {
        serde_json::Value::Array(entries) => entries,
        serde_json::Value::Object(mut object) if object.contains_key("hosts") => {
            match object.remove("hosts") {
                Some(serde_json::Value::Array(entries)) => entries,
                _ => anyhow::bail!("\"hosts\" must be an array of host objects"),
            }
        }
        value @ serde_json::Value::Object(_) => vec![value],
        _ => anyhow::bail!("expected a host object, an array of hosts or an object with \"hosts\""),
    };
    entries
        .into_iter()
        .enumerate()
        .map(|(index, entry)| {
            let name = entry
                .get("name")
                .and_then(serde_json::Value::as_str)
                .map(|name| format!(" (\"{name}\")"))
                .unwrap_or_default();
            serde_json::from_value::<RegisteredServer>(entry).map_err(|error| {
                anyhow::anyhow!(
                    "host entry #{}{name}: {}",
                    index + 1,
                    without_values(&error.to_string())
                )
            })
        })
        .collect()
}

/// Drops the offending value from a serde error text such as
/// `invalid type: string "x", expected u16`, keeping what was expected.
fn without_values(message: &str) -> String {
    for (start, summary) in [
        ("invalid type: ", "wrong type"),
        ("invalid value: ", "invalid value"),
        ("unknown variant ", "unknown value"),
    ] {
        if message.starts_with(start)
            && let Some((_, expected)) = message.split_once(", expected ")
        {
            return format!("{summary}, expected {expected}");
        }
    }
    message.to_owned()
}

fn validate_registry(entries: Vec<RegisteredServer>) -> Result<HashMap<String, RegisteredServer>> {
    let mut servers = HashMap::new();
    for entry in entries {
        let name = entry.name.trim();
        if name.is_empty() || name.chars().any(char::is_control) {
            anyhow::bail!(
                "registered server names must be non-empty and contain no control characters"
            );
        }
        let host = entry
            .destination
            .split_once('@')
            .map_or(entry.destination.as_str(), |(_, host)| host);
        validate_host(host).map_err(|e| anyhow::anyhow!("registered server '{}': {e}", name))?;
        if entry.port == 0 {
            anyhow::bail!("registered server '{}' has invalid port 0", name);
        }
        if entry
            .username
            .as_deref()
            .is_some_and(|user| user.trim().is_empty() || user.chars().any(char::is_control))
        {
            anyhow::bail!("registered server '{}' has an invalid username", name);
        }
        match &entry.authentication {
            Authentication::Password { password } if password.is_empty() => {
                anyhow::bail!("registered server '{}' has an empty password", name)
            }
            Authentication::PrivateKey {
                private_key_path, ..
            } if private_key_path.as_os_str().is_empty() => {
                anyhow::bail!("registered server '{}' has an empty private_key_path", name)
            }
            _ => {}
        }
        if servers
            .insert(
                name.to_owned(),
                RegisteredServer {
                    name: name.to_owned(),
                    ..entry
                },
            )
            .is_some()
        {
            anyhow::bail!("duplicate registered server name: {name}");
        }
    }
    Ok(servers)
}

fn known_hosts_path() -> PathBuf {
    home_dir().join(".ssh").join("known_hosts")
}

fn home_dir() -> PathBuf {
    env::var_os("USERPROFILE")
        .or_else(|| env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Closes idle SSH sessions every 30 seconds. Started once per process for the shared store; it
/// holds a strong reference because the store lives as long as the process.
fn start_idle_reaper(sessions: SessionStore, idle_secs: u64) {
    tokio::spawn(async move {
        loop {
            sleep(Duration::from_secs(30)).await;
            reap_expired(&sessions, idle_secs).await;
        }
    });
}

/// A session is idle when nothing ran for the idle time; one with a running command is not.
async fn is_idle(session: &SessionHandle, idle_secs: u64) -> bool {
    session.running.load(Ordering::SeqCst) == 0
        && session.last_used.lock().await.elapsed().as_secs() >= idle_secs
}

async fn reap_expired(sessions: &SessionStore, idle_secs: u64) {
    let snapshot: Vec<(String, Arc<SessionHandle>)> = {
        let map = sessions.0.lock().await;
        map.iter()
            .map(|(id, session)| (id.clone(), session.clone()))
            .collect()
    };
    let mut expired = Vec::new();
    for (id, session) in snapshot {
        if is_idle(&session, idle_secs).await {
            expired.push(id);
        }
    }
    let mut map = sessions.0.lock().await;
    for id in expired {
        // A command may have arrived since the snapshot; check again before closing.
        let still_idle = match map.get(&id) {
            Some(session) => is_idle(session, idle_secs).await,
            None => false,
        };
        if still_idle && let Some(session) = map.remove(&id) {
            let _ = session.command_tx.send(SessionCommand::Close);
        }
    }
}

fn default_port() -> u16 {
    22
}
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let first = *needle.first()?;
    let mut from = 0;
    while let Some(offset) = haystack[from..].iter().position(|byte| *byte == first) {
        let at = from + offset;
        if haystack[at..].starts_with(needle) {
            return Some(at);
        }
        from = at + 1;
    }
    None
}

/// Turns raw terminal bytes into text. `start_cut` and a cut at the end mean the bytes were
/// cut out of a longer stream, so a partial UTF-8 sequence there is dropped instead of shown as
/// a replacement character.
fn clean_output(bytes: &[u8], start_cut: bool) -> String {
    let mut bytes = bytes;
    if start_cut {
        let skip = bytes.iter().take_while(|b| (**b & 0xC0) == 0x80).count();
        bytes = &bytes[skip.min(3)..];
    }
    let text = match std::str::from_utf8(bytes) {
        Err(error) if error.error_len().is_none() => {
            String::from_utf8_lossy(&bytes[..error.valid_up_to()]).into_owned()
        }
        _ => String::from_utf8_lossy(bytes).into_owned(),
    };
    strip_terminal_controls(&text)
}

/// Removes terminal escape sequences, line-ending CRs and other control characters.
fn strip_terminal_controls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\x1b' => skip_escape_sequence(&mut chars),
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' | '\r' | '\t' => out.push(c),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Consumes the rest of an escape sequence after its ESC: CSI, OSC and other string sequences, or
/// a short sequence with intermediate bytes.
fn skip_escape_sequence(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    match chars.next() {
        Some('[') => {
            for c in chars.by_ref() {
                if ('\u{40}'..='\u{7e}').contains(&c) {
                    break;
                }
            }
        }
        Some(']' | 'P' | 'X' | '^' | '_') => {
            while let Some(c) = chars.next() {
                if c == '\x07' || (c == '\x1b' && chars.next_if_eq(&'\\').is_some()) {
                    break;
                }
            }
        }
        Some('\u{20}'..='\u{2f}') => {
            while chars
                .next_if(|c| ('\u{20}'..='\u{2f}').contains(c))
                .is_some()
            {}
            chars.next();
        }
        _ => {}
    }
}

fn truncate(text: &str) -> String {
    if text.len() <= MAX_OUTPUT_BYTES {
        return text.to_owned();
    }
    let mut end = MAX_OUTPUT_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!(
        "{}\n[output truncated at {MAX_OUTPUT_BYTES} bytes]",
        &text[..end]
    )
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for SshServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION")))
            .with_instructions("The host registry is reloaded from host.json on every list_servers and open_session call, so edits apply without restarting this MCP process. A running SSH session keeps its established connection and credentials; close it and open a new session to apply host changes to that session. If host.json is temporarily invalid, reload returns an error and keeps the last valid registry. If any SSH tool fails, call debug to retrieve the last failure timestamp and detailed error; debug also records nonzero remote command exits. Call list_servers to identify a host, then open_session and reuse its session_id in send_command. For one-shot commands inside a Proxmox container, use `pct exec <CTID> -- <command>` with send_command isolated=true. Do not use interactive `pct enter` with send_command. isolated=true closes stdin and returns output and exit code without persisting shell changes. Use isolated=false when cd or exported variables must persist. Close sessions with close_session when done. If open_session fails with Unknown server key, ask the user to verify the fingerprint out-of-band, then call trust_host_key.")
    }
}

const HELP: &str = "ssh-mcp: registry-driven SSH sessions MCP server

Usage:
  ssh-mcp                           serve MCP over stdio (default)
  ssh-mcp --http <ADDR:PORT>        serve MCP over streamable HTTP at /mcp

Options:
  --http <ADDR:PORT>    listen on ADDR:PORT (e.g. 127.0.0.1:8787) instead of stdio
  -h, --help            show this help

Environment:
  SSH_SETTINGS_FILE     settings.json path (default: settings.json next to the executable)

HTTP mode has no authentication: bind only to a host-internal private address (access control is the network).
Requests to /mcp are served without credentials; GET /healthz returns ok.
HTTP clients share one set of SSH sessions and one failure record (debug) per server process.
Session ids are random UUIDs; restrict network access to trusted hosts.
";

#[derive(Debug, PartialEq)]
struct Cli {
    help: bool,
    http: Option<SocketAddr>,
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Cli> {
    let mut cli = Cli {
        help: false,
        http: None,
    };
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => cli.help = true,
            "--http" => {
                let value = args
                    .next()
                    .context("--http needs an address such as 127.0.0.1:8787")?;
                cli.http = Some(value.parse().with_context(|| {
                    format!("invalid --http address {value}; use IP:PORT, e.g. 127.0.0.1:8787")
                })?);
            }
            other => anyhow::bail!("unknown argument {other}; run with --help"),
        }
    }
    Ok(cli)
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = parse_args(env::args().skip(1))?;
    if cli.help {
        print!("{HELP}");
        return Ok(());
    }
    // One shared store and one idle reaper per process. Every MCP session handler clones this state.
    let config = Config::load()?;
    let shared = SharedState::new();
    // A registry that cannot be read now does not stop the server; list_servers and open_session
    // report the error and a later valid file is picked up.
    match load_registry(&config.registry_path) {
        Ok(servers) => *shared.servers.write().await = servers,
        Err(error) => eprintln!("ssh-mcp: host registry not loaded: {error:#}"),
    }
    start_idle_reaper(shared.sessions.clone(), config.idle_timeout_secs);
    match cli.http {
        Some(addr) => {
            http::serve(addr, move || {
                Ok::<_, io::Error>(SshServer::new(&shared, &config))
            })
            .await?
        }
        None => {
            let service = SshServer::new(&shared, &config)
                .serve(stdio())
                .await
                .context("failed to start stdio MCP transport")?;
            service
                .waiting()
                .await
                .context("MCP server stopped unexpectedly")?;
        }
    }
    Ok(())
}

// The tests run real shells on a pty, so they are Unix only.
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;

    #[tokio::test]
    async fn reaper_closes_a_session_idle_past_the_limit() {
        let (live, _) = open_live(Options::default()).await;
        let (command_tx, mut command_rx) = mpsc::unbounded_channel();
        let session = Arc::new(SessionHandle {
            server_name: "alpha".into(),
            command_tx,
            ssh: live.session.ssh.clone(),
            cancel: watch::channel(false).0,
            running: AtomicUsize::new(0),
            last_used: Mutex::new(tokio::time::Instant::now() - Duration::from_secs(100)),
        });
        let store = SessionStore(Arc::new(Mutex::new(HashMap::from([(
            "s1".into(),
            session,
        )]))));

        reap_expired(&store, 10).await;

        assert!(store.0.lock().await.get("s1").is_none());
        assert!(matches!(
            command_rx.recv().await,
            Some(SessionCommand::Close)
        ));
    }

    #[tokio::test]
    async fn reaper_keeps_a_recently_used_session() {
        let (live, _) = open_live(Options::default()).await;
        let (command_tx, mut command_rx) = mpsc::unbounded_channel();
        let session = Arc::new(SessionHandle {
            server_name: "alpha".into(),
            command_tx,
            ssh: live.session.ssh.clone(),
            cancel: watch::channel(false).0,
            running: AtomicUsize::new(0),
            last_used: Mutex::new(tokio::time::Instant::now()),
        });
        let store = SessionStore(Arc::new(Mutex::new(HashMap::from([(
            "s1".into(),
            session,
        )]))));

        reap_expired(&store, 10).await;

        assert!(store.0.lock().await.get("s1").is_some());
        assert!(command_rx.try_recv().is_err());
    }

    #[test]
    fn settings_file_is_parsed_and_missing_file_means_defaults() {
        let file = TestFile::new();
        assert_eq!(load_settings(&file.0).unwrap(), Settings::default());

        fs::write(
            &file.0,
            r#"{"host_file":"host.json","default_user":"ops","connect_timeout_secs":5,"idle_timeout_secs":600}"#,
        )
        .unwrap();
        assert_eq!(
            load_settings(&file.0).unwrap(),
            Settings {
                host_file: Some(PathBuf::from("host.json")),
                default_user: Some("ops".to_string()),
                connect_timeout_secs: Some(5),
                idle_timeout_secs: Some(600),
            }
        );
    }

    #[test]
    fn tool_router_includes_trust_host_key() {
        let config = Config {
            registry_path: PathBuf::new(),
            default_user: None,
            connect_timeout_secs: 10,
            idle_timeout_secs: DEFAULT_IDLE_TIMEOUT_SECS,
        };
        let server = SshServer::new(&SharedState::new(), &config);
        assert!(
            server
                .tool_router
                .list_all()
                .iter()
                .any(|tool| tool.name == "trust_host_key")
        );
    }

    #[test]
    fn settings_file_rejects_unknown_keys() {
        let file = TestFile::new();
        fs::write(&file.0, r#"{"host_fiel":"typo.json"}"#).unwrap();
        assert!(load_settings(&file.0).is_err());
    }

    struct TestFile(PathBuf);

    impl TestFile {
        fn new() -> Self {
            let unique = Uuid::new_v4().simple().to_string();
            let path = env::temp_dir().join(format!("ssh-mcp-test-{unique}"));
            Self(path)
        }

        fn write(&self, contents: &str) {
            fs::write(&self.0, contents).expect("write test host registry");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&self.0, fs::Permissions::from_mode(0o600))
                    .expect("restrict test host registry");
            }
        }
    }

    impl Drop for TestFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    fn server_for(path: PathBuf) -> SshServer {
        let shared = SharedState::new();
        SshServer {
            tool_router: SshServer::tool_router(),
            servers: shared.servers,
            registry_path: path,
            sessions: shared.sessions,
            last_error: shared.last_error,
            default_user: None,
            connect_timeout_secs: 1,
        }
    }

    const HOST_A: &str = r#"[{"name":"alpha","destination":"alpha.example","authentication":{"type":"password","password":"secret-a"}}]"#;
    const HOST_B: &str = r#"[{"name":"beta","destination":"beta.example","authentication":{"type":"password","password":"secret-b"}}]"#;

    #[tokio::test]
    async fn reload_registry_applies_edits_and_keeps_last_valid_config_on_invalid_json() {
        let registry = TestFile::new();
        registry.write(HOST_A);
        let server = server_for(registry.0.clone());

        server.reload_registry().await.expect("load initial config");
        assert!(server.servers.read().await.contains_key("alpha"));

        registry.write(HOST_B);
        server.reload_registry().await.expect("apply config edit");
        let servers = server.servers.read().await;
        assert!(servers.contains_key("beta"));
        assert!(!servers.contains_key("alpha"));
        drop(servers);

        registry.write("{");
        assert!(server.reload_registry().await.is_err());
        let servers = server.servers.read().await;
        assert!(servers.contains_key("beta"));
        assert!(!servers.contains_key("alpha"));
    }

    #[tokio::test]
    async fn debug_returns_the_latest_recorded_failure_with_context() {
        let server = server_for(PathBuf::new());
        server
            .record_error(
                "open_session",
                Some("alpha"),
                Some("session-123"),
                "host key rejected".to_owned(),
            )
            .await;

        let debug = server.debug().await;
        let rendered = serde_json::to_string(&debug).expect("serialize debug response");
        assert!(rendered.contains("open_session"));
        assert!(rendered.contains("alpha"));
        assert!(rendered.contains("session-123"));
        assert!(rendered.contains("host key rejected"));

        let record = server
            .last_error
            .lock()
            .await
            .clone()
            .expect("error record");
        let timestamp = chrono::DateTime::parse_from_rfc3339(&record.timestamp_utc)
            .expect("UTC RFC3339 timestamp");
        assert_eq!(timestamp.offset().local_minus_utc(), 0);
    }

    fn fixture_key(encoded: &str) -> russh::keys::PublicKey {
        russh::keys::PublicKey::from_openssh(&format!("ssh-ed25519 {encoded}"))
            .expect("parse fixture SSH public key")
    }

    async fn check_host_key(
        path: &std::path::Path,
        host: &str,
        key: russh::keys::PublicKey,
    ) -> bool {
        let mut checker = HostKeyChecker {
            host: host.to_owned(),
            port: 22,
            known_hosts_path: path.to_owned(),
            accept_any: false,
            observed: Arc::new(Mutex::new(None)),
        };
        let key = PublicKeyOrCertificate::from(key);
        checker
            .check_server_key(&key)
            .await
            .expect("host key check should return a decision")
    }

    #[test]
    fn classifies_host_key_results() {
        assert_eq!(classify_host_key(Ok(true)), HostKeyStatus::Known);
        assert_eq!(classify_host_key(Ok(false)), HostKeyStatus::Unknown);
    }

    #[tokio::test]
    async fn classifies_known_unknown_and_changed_keys_and_fingerprint() {
        let known_hosts = TestFile::new();
        let recorded =
            fixture_key("AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ");
        let changed =
            fixture_key("AAAAC3NzaC1lZDI1NTE5AAAAIA6rWI3G1sz07DnfFlrouTcysQlj2P+jpNSOEWD9OJ3X");
        russh::keys::known_hosts::learn_known_hosts_path(
            "server.example",
            22,
            &recorded,
            &known_hosts.0,
        )
        .unwrap();
        let mut checker = HostKeyChecker {
            host: "server.example".into(),
            port: 22,
            known_hosts_path: known_hosts.0.clone(),
            accept_any: false,
            observed: Arc::new(Mutex::new(None)),
        };
        let accepted = PublicKeyOrCertificate::from(recorded.clone());
        assert!(checker.check_server_key(&accepted).await.unwrap());
        let observed = checker.observed.lock().await.clone().unwrap();
        assert_eq!(observed.2, HostKeyStatus::Known);
        assert!(observed.1.starts_with("SHA256:"));
        let unknown =
            fixture_key("AAAAC3NzaC1lZDI1NTE5AAAAIA6rWI3G1sz07DnfFlrouTcysQlj2P+jpNSOEWD9OJ3X");
        let _ = unknown;
        let changed = PublicKeyOrCertificate::from(changed);
        assert!(!checker.check_server_key(&changed).await.unwrap());
        assert_eq!(
            checker.observed.lock().await.as_ref().unwrap().2,
            HostKeyStatus::Changed
        );
    }

    #[tokio::test]
    async fn rejects_a_key_for_a_host_missing_from_known_hosts() {
        let known_hosts = TestFile::new();
        let recorded_key =
            fixture_key("AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ");
        russh::keys::known_hosts::learn_known_hosts_path(
            "other.example",
            22,
            &recorded_key,
            &known_hosts.0,
        )
        .expect("write known host fixture");

        assert!(!check_host_key(&known_hosts.0, "unknown.example", recorded_key).await);
    }

    #[test]
    fn trust_adds_key_when_fingerprint_matches() {
        let known_hosts = TestFile::new();
        let key =
            fixture_key("AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ");
        let fingerprint = key.fingerprint(russh::keys::HashAlg::Sha256).to_string();
        assert_eq!(
            trust_host_key_in(&known_hosts.0, "server.example", 22, &key, &fingerprint).unwrap(),
            TrustOutcome::Added
        );
        assert_eq!(
            classify_host_key(russh::keys::known_hosts::check_known_hosts_path(
                "server.example",
                22,
                &key,
                &known_hosts.0
            )),
            HostKeyStatus::Known
        );
    }

    #[test]
    fn trust_rejects_fingerprint_mismatch_without_writing() {
        let known_hosts = TestFile::new();
        known_hosts.write("existing bytes\n");
        let before = fs::read(&known_hosts.0).unwrap();
        let key =
            fixture_key("AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ");
        let actual = key.fingerprint(russh::keys::HashAlg::Sha256).to_string();
        let error =
            trust_host_key_in(&known_hosts.0, "server.example", 22, &key, "wrong").unwrap_err();
        assert!(error.contains(&actual));
        assert_eq!(fs::read(&known_hosts.0).unwrap(), before);
    }

    #[test]
    fn trust_rejects_changed_key_without_writing() {
        let known_hosts = TestFile::new();
        let old =
            fixture_key("AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ");
        let new =
            fixture_key("AAAAC3NzaC1lZDI1NTE5AAAAIA6rWI3G1sz07DnfFlrouTcysQlj2P+jpNSOEWD9OJ3X");
        russh::keys::known_hosts::learn_known_hosts_path(
            "server.example",
            22,
            &old,
            &known_hosts.0,
        )
        .unwrap();
        let before = fs::read(&known_hosts.0).unwrap();
        let fingerprint = new.fingerprint(russh::keys::HashAlg::Sha256).to_string();
        assert!(
            trust_host_key_in(&known_hosts.0, "server.example", 22, &new, &fingerprint).is_err()
        );
        assert_eq!(fs::read(&known_hosts.0).unwrap(), before);
    }

    #[test]
    fn trust_is_idempotent() {
        let known_hosts = TestFile::new();
        let key =
            fixture_key("AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ");
        let fingerprint = key.fingerprint(russh::keys::HashAlg::Sha256).to_string();
        trust_host_key_in(&known_hosts.0, "server.example", 22, &key, &fingerprint).unwrap();
        let before = fs::read(&known_hosts.0).unwrap();
        assert_eq!(
            trust_host_key_in(&known_hosts.0, "server.example", 22, &key, &fingerprint).unwrap(),
            TrustOutcome::AlreadyTrusted
        );
        assert_eq!(fs::read(&known_hosts.0).unwrap(), before);
    }

    #[cfg(unix)]
    #[test]
    fn trust_creates_missing_file_with_private_mode() {
        use std::os::unix::fs::PermissionsExt;
        let directory = env::temp_dir().join(format!("ssh-mcp-trust-{}", Uuid::new_v4().simple()));
        fs::create_dir(&directory).unwrap();
        let path = directory.join(".ssh/known_hosts");
        let key =
            fixture_key("AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ");
        let fingerprint = key.fingerprint(russh::keys::HashAlg::Sha256).to_string();
        trust_host_key_in(&path, "server.example", 22, &key, &fingerprint).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn rejects_a_changed_key_for_a_known_host() {
        let known_hosts = TestFile::new();
        let recorded_key =
            fixture_key("AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ");
        let changed_key =
            fixture_key("AAAAC3NzaC1lZDI1NTE5AAAAIA6rWI3G1sz07DnfFlrouTcysQlj2P+jpNSOEWD9OJ3X");
        russh::keys::known_hosts::learn_known_hosts_path(
            "server.example",
            22,
            &recorded_key,
            &known_hosts.0,
        )
        .expect("write known host fixture");

        assert!(!check_host_key(&known_hosts.0, "server.example", changed_key).await);
    }

    #[cfg(unix)]
    #[test]
    fn registry_accessible_by_group_or_others_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let registry = TestFile::new();
        registry.write(HOST_A);
        assert!(load_registry(&registry.0).is_ok());

        fs::set_permissions(&registry.0, fs::Permissions::from_mode(0o640)).unwrap();
        let error = load_registry(&registry.0).unwrap_err().to_string();
        assert!(error.contains("chmod 600"), "unexpected error: {error}");
    }

    /// A local `sh` behind the same stream interface the SSH channel offers.
    fn local_shell() -> tokio::io::DuplexStream {
        use std::io::{Read, Write};
        let (client_side, server_side) = tokio::io::duplex(64 * 1024);
        let mut child = std::process::Command::new("sh")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("start local sh");
        let mut child_in = child.stdin.take().unwrap();
        let mut child_out = child.stdout.take().unwrap();
        let (mut from_client, mut to_client) = tokio::io::split(server_side);
        tokio::spawn(async move {
            let mut buf = [0_u8; 4096];
            loop {
                match tokio::io::AsyncReadExt::read(&mut from_client, &mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if child_in.write_all(&buf[..n]).is_err() || child_in.flush().is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let runtime = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            let mut buf = [0_u8; 4096];
            loop {
                match child_out.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let wrote = runtime.block_on(tokio::io::AsyncWriteExt::write_all(
                            &mut to_client,
                            &buf[..n],
                        ));
                        if wrote.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = child.kill();
            let _ = child.wait();
        });
        client_side
    }

    async fn run_one(
        tx: &mpsc::UnboundedSender<SessionCommand>,
        command: &str,
        timeout_secs: u64,
    ) -> std::result::Result<(String, i32), CommandError> {
        let (reply, response) = oneshot::channel();
        tx.send(SessionCommand::Run {
            command: command.to_owned(),
            timeout_secs,
            reply,
        })
        .map_err(|_| CommandError::fatal("session loop ended"))?;
        response
            .await
            .map_err(|_| CommandError::fatal("no reply"))?
    }

    #[tokio::test]
    async fn persistent_command_reading_stdin_does_not_consume_the_framing_line() {
        let (tx, rx) = mpsc::unbounded_channel();
        let (_cancel, cancel_rx) = watch::channel(false);
        tokio::spawn(run_commands(local_shell(), rx, cancel_rx));

        let (output, code) = run_one(&tx, "cat", 5).await.expect("cat returns");
        assert_eq!((output.trim(), code), ("", 0));

        // The shell stays usable and keeps its state between commands.
        run_one(&tx, "cd /tmp", 5).await.expect("cd");
        let (output, code) = run_one(&tx, "pwd", 5).await.expect("pwd");
        assert_eq!((output.trim(), code), ("/tmp", 0));
        let (_, code) = run_one(&tx, "false", 5).await.expect("false");
        assert_eq!(code, 1);
    }

    #[tokio::test]
    async fn timed_out_command_ends_the_session_loop() {
        let (tx, rx) = mpsc::unbounded_channel();
        let (_cancel, cancel_rx) = watch::channel(false);
        tokio::spawn(run_commands(local_shell(), rx, cancel_rx));

        let error = run_one(&tx, "sleep 5", 1).await.unwrap_err();
        assert!(
            error.message.contains("timed out"),
            "unexpected error: {error}"
        );
        assert!(error.ends_session);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(tx.is_closed(), "loop should have ended after the timeout");
    }

    #[tokio::test]
    async fn session_is_dropped_from_the_map_after_a_command_timeout() {
        let registry = TestFile::new();
        registry.write(HOST_A);
        let server = server_for(registry.0.clone());
        let (live, _) = open_live(Options::default()).await;
        server
            .sessions
            .0
            .lock()
            .await
            .insert("s1".into(), live.session());

        let result = server
            .send_command(Parameters(CommandRequest {
                session_id: "s1".into(),
                command: "sleep 5".into(),
                timeout_secs: Some(1),
                isolated: false,
            }))
            .await;
        assert!(result.is_err());
        assert!(server.sessions.0.lock().await.get("s1").is_none());
    }

    use support::{FakeSsh, Options, Shell};

    /// A persistent shell on the in-process server, started the way open_session starts it.
    struct Live {
        server: FakeSsh,
        session: Arc<SessionHandle>,
    }

    async fn open_live(options: Options) -> (Live, Duration) {
        let server = FakeSsh::start(options).await;
        server.trust_host_key();
        let started = std::time::Instant::now();
        let (handle, mut channel) = connect_server(
            "127.0.0.1",
            "tester",
            server.addr.port(),
            &Authentication::Password {
                password: "x".into(),
            },
            server.home.join(".ssh/known_hosts"),
        )
        .await
        .expect("connect");
        start_shell(&mut channel, Duration::from_secs(20))
            .await
            .expect("shell becomes ready");
        let opened_in = started.elapsed();
        let session = spawn_session("alpha".into(), handle, channel);
        (Live { server, session }, opened_in)
    }

    impl Live {
        async fn run(&self, command: &str) -> (String, i32) {
            run_one(&self.session.command_tx, command, 20)
                .await
                .unwrap_or_else(|error| panic!("{command}: {error}"))
        }

        async fn isolated(&self, command: &str) -> (String, i32) {
            run_isolated(
                &self.session.ssh,
                command,
                20,
                self.session.cancel.subscribe(),
            )
            .await
            .unwrap_or_else(|error| panic!("{command}: {error}"))
        }

        fn session(&self) -> Arc<SessionHandle> {
            self.session.clone()
        }
    }

    #[test]
    fn marker_is_found_only_as_a_complete_line() {
        let marker = b"__M_abc__";
        // The echo of a typed line never has the marker whole; a partial or malformed one is skipped.
        assert_eq!(
            scan_marker(b"printf '%s' __M_ abc__\r\n", marker, false),
            MarkerScan::Absent
        );
        assert_eq!(
            scan_marker(b"out\r\n__M_abc__:%s\n' \"$?\"\r\n", marker, true),
            MarkerScan::Absent
        );
        assert_eq!(
            scan_marker(b"out\n__M_abc__:1", marker, true),
            MarkerScan::Pending(4)
        );
        assert_eq!(
            scan_marker(b"out\n__M_abc__:", marker, true),
            MarkerScan::Pending(4)
        );
        assert_eq!(
            scan_marker(b"out\n__M_abc__", marker, false),
            MarkerScan::Pending(4)
        );
        assert_eq!(
            scan_marker(b"out\r\n__M_abc__:17\r\nrest", marker, true),
            MarkerScan::Found {
                start: 5,
                end: 19,
                status: Some(17)
            }
        );
        assert_eq!(
            scan_marker(b"x __M_abc__:%s\n__M_abc__:0\n", marker, true),
            MarkerScan::Found {
                start: 15,
                end: 27,
                status: Some(0)
            }
        );
        assert_eq!(
            scan_marker(b"__M_abc__\r\n", marker, false),
            MarkerScan::Found {
                start: 0,
                end: 11,
                status: None
            }
        );
    }

    #[tokio::test]
    async fn open_waits_for_a_slow_profile_and_the_first_command_works_at_once() {
        for shell in [Shell::Bash, Shell::Dash, Shell::Zsh] {
            let (live, opened_in) = open_live(Options {
                shell,
                profile: "sleep 3".into(),
                ..Options::default()
            })
            .await;
            assert!(
                opened_in >= Duration::from_secs(3),
                "{shell:?} opened after {opened_in:?}, before its profile finished"
            );
            let (output, code) = live.run("echo first").await;
            assert_eq!((output.as_str(), code), ("first\n", 0), "{shell:?}");
            let (output, code) = live.run("echo second; false").await;
            assert_eq!((output.as_str(), code), ("second\n", 1), "{shell:?}");
        }
    }

    #[tokio::test]
    async fn first_commands_are_clean_on_a_fast_shell() {
        for shell in [Shell::Bash, Shell::Dash, Shell::Zsh] {
            let (live, _) = open_live(Options {
                shell,
                ..Options::default()
            })
            .await;
            for round in 0..8 {
                let (output, code) = live.run(&format!("echo n{round}")).await;
                assert_eq!(
                    (output.as_str(), code),
                    (format!("n{round}\n").as_str(), 0),
                    "{shell:?}"
                );
            }
        }
    }

    #[test]
    fn connection_has_keepalive_and_no_inactivity_limit() {
        let config = client_config(Vec::new());
        assert_eq!(config.inactivity_timeout, None);
        assert_eq!(config.keepalive_interval, Some(Duration::from_secs(15)));
        assert_eq!(config.keepalive_max, 3);
    }

    #[tokio::test]
    async fn a_stalled_write_is_bounded_by_the_command_timeout() {
        // Nobody reads the other end and the pipe holds 8 bytes, so the write cannot finish.
        let (stalled, _peer) = tokio::io::duplex(8);
        let (tx, rx) = mpsc::unbounded_channel();
        let (_cancel, cancel_rx) = watch::channel(false);
        tokio::spawn(run_commands(stalled, rx, cancel_rx));
        let started = std::time::Instant::now();
        let error = run_one(&tx, "echo hello", 1).await.unwrap_err();
        assert!(
            error.message.contains("timed out"),
            "unexpected error: {error}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn collector_keeps_small_output_whole() {
        let mut output = OutputCollector::default();
        output.push(b"hello ");
        output.push("w\u{f6}rld\n".as_bytes());
        assert_eq!(output.into_text(), "hello w\u{f6}rld\n");
    }

    #[test]
    fn collector_keeps_head_and_tail_and_counts_the_rest() {
        let mut output = OutputCollector::default();
        let total = MAX_OUTPUT_BYTES * 5 + 123;
        let data: Vec<u8> = (0..total).map(|i| b'a' + (i % 26) as u8).collect();
        for part in data.chunks(1000) {
            output.push(part);
        }
        let text = output.into_text();
        let omitted = total - HEAD_BYTES - TAIL_BYTES;
        let notice = format!("\n[... {omitted} bytes omitted ...]\n");
        let (head, tail) = text
            .split_once(&notice)
            .expect("notice between head and tail");
        assert_eq!(head.as_bytes(), &data[..HEAD_BYTES]);
        assert_eq!(tail.as_bytes(), &data[total - TAIL_BYTES..]);
    }

    #[test]
    fn collector_never_shows_half_a_character_at_the_cuts() {
        let mut output = OutputCollector::default();
        let text = "\u{c4}".repeat(MAX_OUTPUT_BYTES);
        output.push(text.as_bytes());
        let rendered = output.into_text();
        assert!(
            !rendered.contains('\u{fffd}'),
            "replacement character in output"
        );
        assert!(rendered.contains("bytes omitted"));
    }

    #[tokio::test]
    async fn large_output_keeps_start_and_end_with_a_notice() {
        let (live, _) = open_live(Options::default()).await;
        let (output, code) = live.run("seq 1 60000").await;
        assert_eq!(code, 0);
        let first = output.lines().next().unwrap();
        assert_eq!(first, "1");
        assert!(
            output.contains("bytes omitted"),
            "no notice in {} bytes",
            output.len()
        );
        assert!(
            output.trim_end().ends_with("60000"),
            "tail is {:?}",
            &output[output.len() - 20..]
        );
        assert!(output.len() < MAX_OUTPUT_BYTES + 100);
    }

    #[tokio::test]
    async fn awkward_commands_run_unchanged_on_bash_dash_and_zsh() {
        for shell in [Shell::Bash, Shell::Dash, Shell::Zsh] {
            let (live, _) = open_live(Options {
                shell,
                ..Options::default()
            })
            .await;
            let tab = live.run("printf '%s\\n' \"a\tb\"").await;
            assert_eq!(tab.1, 0, "{shell:?}");
            assert!(
                tab.0.contains("a\tb"),
                "{shell:?}: tab changed: {:?}",
                tab.0
            );
            let bang = live.run("echo \"hello!world\"").await;
            assert_eq!(bang.1, 0, "{shell:?}: {:?}", bang.0);
            assert!(bang.0.contains("hello!world"), "{shell:?}: {:?}", bang.0);
            let quotes = live
                .run("echo 'it'\\''s' \"q\\\"d\" $((2+3)) '$HOME'")
                .await;
            assert!(
                quotes.0.contains("it's q\"d 5 $HOME"),
                "{shell:?}: {:?}",
                quotes.0
            );
            // set -x must not break the framing of later commands.
            live.run("set -x").await;
            let traced = live.run("echo traced").await;
            assert_eq!(traced.1, 0, "{shell:?}");
            assert!(traced.0.contains("traced"), "{shell:?}: {:?}", traced.0);
            live.run("set +x").await;
            // A broken quote is an error of that command, not a hang or a lost session.
            let (output, code) = live.run("echo it's").await;
            assert_ne!(code, 0, "{shell:?}: {output:?}");
            let after = live.run("echo still-alive").await;
            assert!(after.0.contains("still-alive"), "{shell:?}: {:?}", after.0);
        }
    }

    #[tokio::test]
    async fn long_lines_run_whole_or_are_refused_never_cut() {
        for shell in [Shell::Bash, Shell::Dash, Shell::Zsh] {
            let (live, _) = open_live(Options {
                shell,
                ..Options::default()
            })
            .await;
            let body = "x".repeat(3000);
            let (output, code) = live.run(&format!("printf %s {body}")).await;
            assert_eq!(code, 0, "{shell:?}");
            assert!(
                output.contains(&body) && !output.contains(&"x".repeat(3001)),
                "{shell:?}"
            );
            let error = run_one(
                &live.session.command_tx,
                &format!("printf %s {}", "y".repeat(6000)),
                20,
            )
            .await
            .unwrap_err();
            assert!(error.message.contains("too long"), "{shell:?}: {error}");
            assert!(!error.ends_session);
            // Quoting grows the line, so the limit counts the line as sent.
            let quotes = "'".repeat(1500);
            let error = run_one(&live.session.command_tx, &format!("echo {quotes}"), 20)
                .await
                .unwrap_err();
            assert!(error.message.contains("too long"), "{shell:?}: {error}");
            let (output, _) = live.run("echo fine").await;
            assert!(output.contains("fine"), "{shell:?}");
        }
    }

    #[tokio::test]
    async fn isolated_command_returns_output_and_exit_code() {
        let (live, _) = open_live(Options::default()).await;
        let (output, code) = live.isolated("echo hi; echo err >&2; exit 3").await;
        assert_eq!(code, 3);
        assert!(
            output.contains("hi") && output.contains("err"),
            "{output:?}"
        );
        let (output, code) = live.run("echo again").await;
        assert_eq!((output.trim(), code), ("again", 0));
    }

    #[tokio::test]
    async fn isolated_command_preserves_exit_codes_and_trailing_comments() {
        let (live, _) = open_live(Options::default()).await;
        for (command, expected) in [
            ("exit 0", 0),
            ("exit 3", 3),
            ("exit 42", 42),
            ("definitely_not_a_command_xyz", 127),
            ("sh -c 'kill -TERM $$'", 143),
            ("exit 255", 255),
            ("false", 1),
            ("echo commented # trailing comment", 0),
            (": # no output", 0),
        ] {
            let (output, code) = live.isolated(command).await;
            assert_eq!(code, expected, "command: {command}");
            if command == "echo commented # trailing comment" {
                assert_eq!(output.trim(), "commented");
            } else if command == ": # no output" {
                assert_eq!(output.trim(), "");
            }
        }
    }

    #[tokio::test]
    async fn isolated_command_uses_the_login_shell_home_and_no_persistent_state() {
        let (live, _) = open_live(Options {
            profile: "export FROM_LOGIN_PROFILE=yes".into(),
            ..Options::default()
        })
        .await;
        live.run("cd /tmp; export PERSISTENT_ONLY=1").await;
        let (output, code) = live
            .isolated("pwd; echo ${FROM_LOGIN_PROFILE:-missing} ${PERSISTENT_ONLY:-unset}; if (exec </dev/tty) 2>/dev/null; then echo tty; else echo notty; fi")
            .await;
        assert_eq!(code, 0);
        let home = live.server.home.display().to_string();
        assert_eq!(
            output.lines().collect::<Vec<_>>(),
            [home.as_str(), "yes unset", "notty"]
        );
        // The isolated command changed nothing in the persistent shell.
        live.isolated("cd /; export PERSISTENT_ONLY=changed").await;
        let (output, _) = live.run("pwd; echo $PERSISTENT_ONLY").await;
        assert_eq!(output.lines().collect::<Vec<_>>(), ["/tmp", "1"]);
    }

    #[tokio::test]
    async fn isolated_commands_run_in_parallel_with_each_other_and_the_persistent_shell() {
        let (live, _) = open_live(Options::default()).await;
        let started = std::time::Instant::now();
        let (a, b, c) = tokio::join!(
            live.isolated("sleep 2; echo a"),
            live.isolated("sleep 2; echo b"),
            live.run("sleep 2; echo c"),
        );
        assert!(
            started.elapsed() < Duration::from_millis(3500),
            "ran one after another"
        );
        assert!(a.0.contains('a') && b.0.contains('b') && c.0.contains('c'));
    }

    #[tokio::test]
    async fn isolated_timeout_returns_partial_output_and_keeps_the_session() {
        let (live, _) = open_live(Options::default()).await;
        let base = live.server.live_pids().len();
        let error = run_isolated(
            &live.session.ssh,
            "echo partial-line; exec sleep 30",
            2,
            live.session.cancel.subscribe(),
        )
        .await
        .unwrap_err();
        assert!(error.message.contains("timed out"), "{error}");
        assert!(error.message.contains("may still be running"), "{error}");
        assert!(error.partial.contains("partial-line"), "{error}");
        assert!(!error.ends_session);
        // The remote process was asked to stop.
        for _ in 0..40 {
            if live.server.live_pids().len() <= base {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            live.server.live_pids().len() <= base,
            "remote process still running"
        );
        // Persistent shell and further isolated commands are unaffected.
        assert_eq!(live.isolated("echo after").await.1, 0);
        assert!(live.run("echo persistent").await.0.contains("persistent"));
    }

    #[tokio::test]
    async fn isolated_command_reports_a_refused_channel() {
        let (live, _) = open_live(Options {
            max_channels: 1,
            ..Options::default()
        })
        .await;
        let error = run_isolated(
            &live.session.ssh,
            "echo hi",
            5,
            live.session.cancel.subscribe(),
        )
        .await
        .unwrap_err();
        assert!(error.message.contains("refused another channel"), "{error}");
        assert!(!error.ends_session);
        assert!(live.run("echo hi").await.0.contains("hi"));
    }

    #[test]
    fn terminal_escapes_and_crlf_are_removed() {
        assert_eq!(
            strip_terminal_controls(
                "\x1b[31mred\x1b[0m\r\nnext\x1b]0;title\x07 \x1b(Bdone\x07\r\n"
            ),
            "red\nnext done\n"
        );
        assert_eq!(
            strip_terminal_controls("a\x1b[?2004hb\x1b[1;32;40mc"),
            "abc"
        );
        assert_eq!(
            strip_terminal_controls("tab\there\rlone"),
            "tab\there\rlone"
        );
    }

    #[tokio::test]
    async fn results_have_no_prompt_job_or_color_noise() {
        for shell in [Shell::Bash, Shell::Dash, Shell::Zsh] {
            let (live, _) = open_live(Options {
                shell,
                profile: "PROMPT_COMMAND='echo prompt-command-ran'".into(),
                ..Options::default()
            })
            .await;
            // A continuation prompt must not show up either.
            let (output, code) = live.run("echo 'a\\\nb'").await;
            assert_eq!(code, 0, "{shell:?}");
            assert_eq!(output, "a\\\nb\n", "{shell:?}");
            let (output, _) = live.run("printf '\\033[31mred\\033[0m\\n'").await;
            assert_eq!(output, "red\n", "{shell:?}");
            // A finished background job leaves no "Done" notice in the next result.
            live.run("(sleep 0.1; exit 3) &").await;
            tokio::time::sleep(Duration::from_millis(500)).await;
            let (output, code) = live.run("true").await;
            assert_eq!((output.as_str(), code), ("", 0), "{shell:?}");
            let (output, _) = live.run("printf 'no newline'").await;
            assert_eq!(output, "no newline", "{shell:?}");
            let (output, _) = live.run("printf 'x\\n\\n'").await;
            assert_eq!(output, "x\n\n", "{shell:?}");
        }
    }

    #[tokio::test]
    async fn session_is_removed_when_the_shell_exits_during_a_command() {
        let registry = TestFile::new();
        registry.write(HOST_A);
        let server = server_for(registry.0.clone());
        let (live, _) = open_live(Options::default()).await;
        server
            .sessions
            .0
            .lock()
            .await
            .insert("s1".into(), live.session());
        let call = |command: &str| {
            server.send_command(Parameters(CommandRequest {
                session_id: "s1".into(),
                command: command.into(),
                timeout_secs: Some(10),
                isolated: false,
            }))
        };

        let error = call("exit").await.unwrap_err();
        assert!(error.message.contains("closed"), "{error:?}");
        assert!(server.sessions.0.lock().await.get("s1").is_none());
        let error = call("echo again").await.unwrap_err();
        assert!(error.message.contains("unknown or expired"), "{error:?}");
    }

    #[tokio::test]
    async fn session_whose_shell_died_while_idle_is_not_listed_as_active() {
        let registry = TestFile::new();
        registry.write(HOST_A);
        let server = server_for(registry.0.clone());
        let (live, _) = open_live(Options::default()).await;
        server
            .sessions
            .0
            .lock()
            .await
            .insert("s1".into(), live.session());
        let listing = || async {
            let result = server.list_servers().await.unwrap();
            serde_json::to_string(&result).unwrap()
        };
        assert!(listing().await.contains("active sessions: 1"));

        live.run("sh -c 'sleep 0.3; kill -9 $PPID' &").await;
        for _ in 0..50 {
            if live.session.command_tx.is_closed() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(listing().await.contains("active sessions: 0"));
        let error = server
            .send_command(Parameters(CommandRequest {
                session_id: "s1".into(),
                command: "echo hi".into(),
                timeout_secs: Some(5),
                isolated: false,
            }))
            .await
            .unwrap_err();
        assert!(error.message.contains("unknown or expired"), "{error:?}");
    }

    #[tokio::test]
    async fn close_session_stops_running_persistent_and_isolated_commands() {
        let registry = TestFile::new();
        registry.write(HOST_A);
        let server = server_for(registry.0.clone());
        let (live, _) = open_live(Options::default()).await;
        let home = live.server.home.clone();
        server
            .sessions
            .0
            .lock()
            .await
            .insert("s1".into(), live.session());
        let call = |command: &str, isolated: bool| {
            server.send_command(Parameters(CommandRequest {
                session_id: "s1".into(),
                command: command.into(),
                timeout_secs: Some(60),
                isolated,
            }))
        };

        let persistent = call(
            "echo started; sleep 3; touch \"$HOME/persistent-done\"",
            false,
        );
        let isolated = call("echo started; sleep 3; touch \"$HOME/isolated-done\"", true);
        let close = async {
            tokio::time::sleep(Duration::from_millis(1000)).await;
            let started = std::time::Instant::now();
            let result = server
                .close_session(Parameters(SessionRequest {
                    session_id: "s1".into(),
                }))
                .await;
            (result, started.elapsed())
        };
        let (persistent, isolated, (closed, close_took)) =
            tokio::join!(persistent, isolated, close);

        assert!(closed.is_ok());
        assert!(
            close_took < Duration::from_secs(3),
            "close waited {close_took:?}"
        );
        let persistent = persistent.unwrap_err();
        let isolated = isolated.unwrap_err();
        assert!(persistent.message.contains("closed"), "{persistent:?}");
        assert!(isolated.message.contains("closed"), "{isolated:?}");
        assert!(
            isolated.message.contains("started"),
            "partial output missing: {isolated:?}"
        );
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert!(
            !home.join("persistent-done").exists(),
            "persistent command kept running"
        );
        assert!(
            !home.join("isolated-done").exists(),
            "isolated command kept running"
        );
        assert!(server.sessions.0.lock().await.get("s1").is_none());
    }

    #[tokio::test]
    async fn debug_record_of_a_failed_command_does_not_contain_the_command_text() {
        let registry = TestFile::new();
        registry.write(HOST_A);
        let server = server_for(registry.0.clone());
        let (live, _) = open_live(Options::default()).await;
        server
            .sessions
            .0
            .lock()
            .await
            .insert("s1".into(), live.session());
        for isolated in [false, true] {
            let result = server
                .send_command(Parameters(CommandRequest {
                    session_id: "s1".into(),
                    command: "(exit 3) # COMMAND_TEXT_MARKER".into(),
                    timeout_secs: Some(10),
                    isolated,
                }))
                .await;
            assert!(result.is_ok(), "isolated={isolated}: {result:?}");
            let record = server.last_error.lock().await.clone();
            let record = record.map(|r| r.detail).unwrap_or_default();
            assert!(
                record.contains("exit code 3"),
                "isolated={isolated}: {record}"
            );
            assert!(
                !record.contains("COMMAND_TEXT_MARKER"),
                "isolated={isolated}: {record}"
            );
        }
    }

    #[test]
    fn invalid_registry_errors_name_the_entry_and_field_without_values() {
        let registry = TestFile::new();
        for (text, expected, secret) in [
            ("{", "not valid JSON", ""),
            ("[1]", "host entry #1", ""),
            (
                r#"[{"name":"a","destination":"h","authentication":{"type":"password"}}]"#,
                "host entry #1 (\"a\"): missing field `password`",
                "",
            ),
            (
                r#"[{"name":"a","destination":"h","authentication":{"type":"password","password":"x"}},
                    {"name":"b","destination":"h","port":"PORT-SECRET-77","authentication":{"type":"password","password":"x"}}]"#,
                "host entry #2 (\"b\")",
                "PORT-SECRET-77",
            ),
            (
                r#"{"hosts":[{"name":"c","destination":"h","authentication":{"type":"token-SECRET-88"}}]}"#,
                "host entry #1 (\"c\")",
                "token-SECRET-88",
            ),
            (
                r#"{"name":"d","destination":"h","authentication":{"type":"password","password":123456}}"#,
                "host entry #1 (\"d\")",
                "123456",
            ),
            (r#"{"hosts":"nope"}"#, "must be an array", ""),
        ] {
            registry.write(text);
            let error = format!("{:#}", load_registry(&registry.0).unwrap_err());
            assert!(error.contains(expected), "{error}");
            if !secret.is_empty() {
                assert!(!error.contains(secret), "value leaked: {error}");
            }
        }
    }

    #[test]
    fn example_registry_loads() {
        let entries = parse_registry(include_str!("../host.example.json")).unwrap();
        assert!(validate_registry(entries).is_ok());
    }

    #[tokio::test]
    async fn trust_host_key_records_a_registry_reload_failure_for_debug() {
        let registry = TestFile::new();
        registry.write("{");
        let server = server_for(registry.0.clone());
        let result = server
            .trust_host_key(Parameters(TrustHostKeyRequest {
                server: "alpha".into(),
                fingerprint: "SHA256:x".into(),
            }))
            .await;
        assert!(result.is_err());
        let record = server
            .last_error
            .lock()
            .await
            .clone()
            .expect("failure recorded");
        assert_eq!(record.operation, "trust_host_key");
        assert!(record.detail.contains("reload"), "{}", record.detail);
    }

    #[tokio::test]
    async fn missing_known_hosts_still_reports_the_server_fingerprint() {
        let server = FakeSsh::start(Options::default()).await;
        let error = match connect_server(
            "127.0.0.1",
            "tester",
            server.addr.port(),
            &Authentication::Password {
                password: "x".into(),
            },
            server.home.join(".ssh/known_hosts"),
        )
        .await
        {
            Ok(_) => panic!("an unknown host must not connect"),
            Err(error) => error,
        };
        let fingerprint = server
            .host_key
            .fingerprint(russh::keys::HashAlg::Sha256)
            .to_string();
        assert!(error.contains("Unknown server key"), "{error}");
        assert!(error.contains(&fingerprint), "{error}");
        assert!(error.contains("trust_host_key"), "{error}");
        assert!(!server.home.join(".ssh/known_hosts").exists());
    }

    async fn connect_to(server: &FakeSsh) -> std::result::Result<(), String> {
        connect_server(
            "127.0.0.1",
            "tester",
            server.addr.port(),
            &Authentication::Password {
                password: "x".into(),
            },
            server.home.join(".ssh/known_hosts"),
        )
        .await
        .map(|_| ())
    }

    #[tokio::test]
    async fn a_recorded_ecdsa_key_is_enough_when_the_server_also_has_ed25519() {
        let server = FakeSsh::start(Options {
            ecdsa_host_key: true,
            ..Options::default()
        })
        .await;
        server.trust_ecdsa_host_key();
        connect_to(&server)
            .await
            .expect("the recorded ECDSA key is the one offered");
    }

    #[tokio::test]
    async fn an_invalid_known_hosts_entry_is_reported_as_unreadable_not_unknown() {
        let server = FakeSsh::start(Options::default()).await;
        fs::write(
            server.home.join(".ssh/known_hosts"),
            format!(
                "[{}]:{} ssh-ed25519 not-base64!!\n",
                server.addr.ip(),
                server.addr.port()
            ),
        )
        .unwrap();
        let error = connect_to(&server).await.unwrap_err();
        assert!(error.contains("known_hosts could not be read"), "{error}");
        assert!(!error.contains("Unknown server key"), "{error}");
        // An entry for another host does not matter.
        fs::write(
            server.home.join(".ssh/known_hosts"),
            "other.example ssh-ed25519 not-base64!!\n",
        )
        .unwrap();
        let error = connect_to(&server).await.unwrap_err();
        assert!(error.contains("Unknown server key"), "{error}");
    }

    #[test]
    fn unreadable_known_hosts_is_not_classified_as_unknown() {
        assert_eq!(
            classify_host_key(Err(russh::keys::Error::NoHomeDir)),
            HostKeyStatus::Unreadable
        );
        let known_hosts = TestFile::new();
        known_hosts.write("server.example ssh-ed25519 not-base64!!\n");
        let key =
            fixture_key("AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ");
        let fingerprint = key.fingerprint(russh::keys::HashAlg::Sha256).to_string();
        let error = trust_host_key_in(&known_hosts.0, "server.example", 22, &key, &fingerprint)
            .unwrap_err();
        assert!(error.contains("cannot be read"), "{error}");
    }

    #[tokio::test]
    async fn reaper_keeps_a_session_with_a_running_command() {
        let (live, _) = open_live(Options::default()).await;
        let session = live.session();
        *session.last_used.lock().await = tokio::time::Instant::now() - Duration::from_secs(100);
        let store = SessionStore(Arc::new(Mutex::new(HashMap::from([(
            "s1".into(),
            session.clone(),
        )]))));

        let running = RunningCommand::start(&session.running);
        reap_expired(&store, 10).await;
        assert!(
            store.0.lock().await.get("s1").is_some(),
            "reaped during a command"
        );

        drop(running);
        reap_expired(&store, 10).await;
        assert!(store.0.lock().await.get("s1").is_none());
    }

    #[test]
    fn empty_ssh_user_does_not_hide_the_settings_file_user() {
        let some = |text: &str| Some(text.to_owned());
        assert_eq!(pick_default_user(some(""), some("ops")), some("ops"));
        assert_eq!(pick_default_user(some("  "), some("ops")), some("ops"));
        assert_eq!(pick_default_user(some("root"), some("ops")), some("root"));
        assert_eq!(pick_default_user(None, some("ops")), some("ops"));
        assert_eq!(pick_default_user(some(""), some("")), None);
        assert_eq!(pick_default_user(None, None), None);
    }

    #[tokio::test]
    async fn marker_search_stays_linear_for_large_output() {
        let marker = format!("{COMMAND_PREFIX}{}__", Uuid::new_v4().simple());
        let (mut writer, mut reader) = tokio::io::duplex(64 * 1024);
        let end = format!("\n{marker}:0\n");
        let sender = tokio::spawn(async move {
            let line = format!("{}\n", "0123456789abcdef".repeat(8));
            let block = line.repeat(512);
            for _ in 0..(120 * 1024 * 1024 / block.len()) {
                writer.write_all(block.as_bytes()).await.unwrap();
            }
            writer.write_all(end.as_bytes()).await.unwrap();
        });
        let started = std::time::Instant::now();
        let (_never_cancelled, cancel) = watch::channel(false);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
        let (output, status) =
            read_until_marker(&mut reader, marker.as_bytes(), true, deadline, cancel)
                .await
                .unwrap();
        sender.await.unwrap();
        assert_eq!(status, Some(0));
        assert!(output.into_text().contains("bytes omitted"));
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "120 MB took {:?}",
            started.elapsed()
        );
    }
}
