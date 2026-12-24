# SSH MCP

Rust-based MCP server that opens persistent SSH shell sessions over stdio (default) or streamable HTTP without authentication (bind only to a private network address). It supports password and private-key authentication, and checks server keys against the current user's `known_hosts` file.

## Features

- Load one or more SSH hosts from a local JSON registry.
- Reload registry changes on `list_servers` and `open_session` calls without restarting the MCP process.
- Run commands in persistent sessions or as isolated one-shot commands.
- Record the most recent tool failure for inspection with `debug`.
- Reject unknown or changed SSH server keys.
- Serve MCP over stdio (default) or streamable HTTP at `/mcp`; in HTTP mode all clients of the server share its SSH sessions and failure record.

## Configuration

Copy [`host.example.json`](host.example.json) to `host.json` in the same directory as `ssh-mcp.exe`, then replace the placeholder values. By default, the server reads settings from this adjacent `host.json`; the MCP client's working directory does not affect that lookup. The registry accepts a single host object, an array of hosts, or an object containing a `hosts` array.

Each host has the following fields:

| Field | Required | Description |
| --- | --- | --- |
| `name` | Yes | Unique name used to select the host in MCP calls. |
| `destination` | Yes | Hostname or IP address. It may be prefixed with `username@`. |
| `port` | No | SSH port; defaults to `22`. |
| `username` | No | SSH account name. Can be supplied in `destination` or through `SSH_USER`. |
| `authentication` | Yes | An authentication object described below. |
| `description` | No | Human-readable label shown by `list_servers`. |

Authentication supports these forms:

```json
{"type":"password","password":"replace-me"}
```

```json
{"type":"private_key","private_key_path":"C:\\Users\\you\\.ssh\\id_ed25519","passphrase":""}
```

Use an absolute key path to avoid ambiguity about the process working directory. Unknown server keys can be trusted with `trust_host_key` after verifying the fingerprint directly on the server. Changed keys are always rejected.

Set `SSH_HOST_FILE` to override the adjacent `host.json` path. The older `SSH_SERVERS_FILE` variable is also supported; relative override paths are resolved from the MCP process's working directory. `host.json` is Git-ignored because it contains credentials; on Unix, make it mode 0600 (group/other access is rejected) and never commit it.

The registry is reloaded on every `list_servers` and `open_session` call. A valid edit applies to the next call without restarting the process. If the file is temporarily invalid, the call reports a reload error and the last valid registry stays active. Existing sessions keep their original connection and credentials; close and reopen them to apply host changes.

## MCP tools

| Tool | Purpose |
| --- | --- |
| `list_servers` | Reload the registry and list host names, authentication types, and active session counts. Credentials are not returned. |
| `open_session` | Reload the registry, authenticate to a selected host, and return a reusable `session_id`. |
| `trust_host_key` | Trust a server key only when the supplied fingerprint matches the key observed during an unauthenticated SSH handshake. Inputs: `server`, `fingerprint`. |
| `send_command` | Run a single-line command in a session, in the persistent shell or isolated, and return its output and exit code. |
| `close_session` | Stop running commands, then close the SSH session. |
| `debug` | Return the latest failure's UTC time, operation, host/session context, and details. |

`send_command` uses the persistent shell by default, so directory changes and exported variables remain in effect for later commands. Commands for the persistent shell are typed as one line (`eval` of the quoted command) of at most about 3900 bytes, without control characters except tab; longer ones are refused, never cut. A shell that is slow to start (a login profile that sleeps) is waited for in `open_session`, so the first command can follow at once.

Set `isolated: true` to run a one-shot command on its own channel of the same SSH connection, without a terminal and with stdin closed. It goes through the user's login shell (`-lc`), so `PATH` matches an interactive login (for example `/usr/sbin` for `pct`). It starts in the home directory, does not see `cd` or exported variables of the persistent shell and changes nothing there. Isolated commands may run in parallel, also next to the persistent shell. If the server refuses another channel, the call fails with an error. On timeout or when the session is closed, the channel is closed and the remote process is asked to stop (`SIGTERM`), but it may still run; the error carries the partial output.

The optional `timeout_secs` argument defaults to 30 seconds and is limited to 1–300 seconds. A timeout of the persistent shell closes the session. The command stdin is empty, so commands that read stdin (such as `cat`) receive EOF. Completion markers are plain text on the same output channel of the persistent shell; the command cannot read them through stdin. Background jobs left running with `&` may write into later results of the persistent shell. `close_session` stops running commands. Sessions expire after the configured idle timeout (a session with a running command does not) and close when the MCP process exits. The connection sends keepalives every 15 seconds and has no inactivity limit, so quiet commands and idle sessions stay connected.

The most recent failure is held in memory until another failure or process exit. Successful calls do not clear it. Nonzero remote command exit codes are recorded with their output. Command text and credentials are not recorded, but output from a failed remote command may be included and can contain sensitive data. Output over 64 KiB keeps the first and the last 32 KiB with a notice of the omitted byte count between them.

## 알 수 없는 호스트 키 승인

1. `open_session`을 호출했을 때 `Unknown server key (<알고리즘> SHA256:...)` 오류가 나오면, 서버 키를 아직 신뢰하지 않은 상태입니다.
2. 대상 서버에 접속해 `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`를 실행하고 지문을 직접 확인합니다. 오류 메시지의 지문을 그대로 복사하는 것은 확인이 아닙니다.
3. `trust_host_key`에 `server`와 직접 확인한 `fingerprint`를 전달합니다. 관측된 키의 지문과 일치할 때만 키가 현재 사용자의 `~/.ssh/known_hosts`에 추가됩니다. 파일이 없으면 디렉터리와 파일은 각각 권한 `0700`과 `0600`으로 생성됩니다.
4. `open_session`을 다시 호출합니다.

이 확인은 인증 없이 SSH 핸드셰이크만 수행합니다. 서버 키가 변경되어 `Server key CHANGED` 오류가 발생한 경우에는 승인 대상이 아니며, `trust_host_key`로도 거부됩니다.

## HTTP mode

`ssh-mcp --http 10.0.0.5:8787` serves MCP over streamable HTTP at `http://10.0.0.5:8787/mcp`. With no arguments the server still uses stdio. `--help` lists the options. `--token-file` is not an option: it is rejected as an unknown argument.

HTTP mode has no authentication. Access control is the network: bind only to a host-internal private address (for example a Proxmox private bridge IP), never to a public interface. Requests to `/mcp` need no credentials, and `GET /healthz` returns `200 ok`.

All MCP sessions of one server process share one set of SSH sessions and one last-failure record (`debug`). Any client that can reach the server can use the SSH sessions opened by another client and read its `debug` output. Session ids are random UUIDs, which limits accidental use but is not an access control. Restrict network access to trusted hosts only. Each MCP session still gets its own handler and registry snapshot, and closing an MCP session does not close SSH sessions opened through the shared store; they close on `close_session`, on idle timeout, or when the process exits. Host passwords and keys are never logged.

Binding `0.0.0.0` or `[::]` is allowed but logs a warning that there is no authentication, so the address must be on a private network. The server speaks plain HTTP only.

## Security

Anyone who can call this MCP's tools can run arbitrary remote commands with the permissions of a registered SSH account. There is no command allowlist or per-command confirmation. Do not register a root account; use a dedicated, restricted account with only the permissions the MCP needs, and register only approved hosts.

By default this server uses MCP over stdio and does not listen for network connections. With `--http` it listens on the address you give, without authentication, so bind only to a private network address (see HTTP mode). Publishing this repository on GitHub does not by itself expose the running MCP process. Access depends on who can invoke the configured local process and on the credentials in the local, Git-ignored `host.json`.

## Build and test

Requires Rust 1.89 or later and Cargo. From the repository directory:

```powershell
cargo build --release --locked
cargo test --locked
```

Linux and macOS are the tested platforms. The Unix-only code (file modes, the in-process SSH server of the tests) is gated by `cfg(unix)`, so Windows is meant to build, but a Windows build has not been tested, and the unit and pty tests only run on Unix. On Windows the release executable is `target\release\ssh-mcp.exe`. After building from the repository root, copy the example registry beside it:

```powershell
Copy-Item .\host.example.json .\target\release\host.json
```

Replace the example credentials before use. Configure the MCP client to launch `ssh-mcp.exe`; its working directory can be set independently because the default registry path is resolved beside the executable.

## Settings file

`settings.json` (beside the executable, or the file named by `SSH_SETTINGS_FILE`) holds non-secret settings. It is optional; a missing file means defaults. An invalid file stops the server at startup.

| Key | Description |
| --- | --- |
| `host_file` | Host registry path. Relative paths are resolved from the settings file's directory. |
| `default_user` | Fallback username, or `null`. |
| `connect_timeout_secs` | 1–60, default `10`. |
| `idle_timeout_secs` | 30–86400, default `1800`. |

The settings file is not stored in this repository. Keep it outside the repository and point the server at it with `SSH_SETTINGS_FILE`. Environment variables (see below) take precedence over the file.

## Environment variables

| Variable | Description |
| --- | --- |
| `SSH_HOST_FILE` | Path to the host registry. Takes precedence over `SSH_SERVERS_FILE`. |
| `SSH_SERVERS_FILE` | Legacy alias for the registry path. |
| `SSH_USER` | Fallback username when the host entry and destination omit one. |
| `SSH_CONNECT_TIMEOUT_SECS` | SSH connection timeout in seconds; accepted range is 1–60, default is 10. |
| `SSH_IDLE_TIMEOUT_SECS` | Idle session timeout in seconds; accepted range is 30–86400, default is 1800. |
