# SSH MCP

Rust-based MCP server that opens persistent SSH shell sessions over stdio (default) or streamable HTTP with bearer-token auth. It supports password and private-key authentication, and checks server keys against the current user's `known_hosts` file.

## Features

- Load one or more SSH hosts from a local JSON registry.
- Reload registry changes on `list_servers` and `open_session` calls without restarting the MCP process.
- Run commands in persistent sessions or as isolated one-shot commands.
- Record the most recent tool failure for inspection with `debug`.
- Reject unknown or changed SSH server keys.
- Serve MCP over stdio (default) or streamable HTTP at `/mcp`; each HTTP MCP session gets its own SSH sessions and failure record.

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
| `send_command` | Run a single-line command in a session and return its output and exit code. |
| `close_session` | Close a persistent SSH session. |
| `debug` | Return the latest failure's UTC time, operation, host/session context, and details. |

`send_command` uses the persistent shell by default, so directory changes and exported variables remain in effect for later commands. Set `isolated: true` to run a one-shot command without preserving shell changes. Isolated mode requires common POSIX shell utilities on the remote host, including `mktemp`, `cat`, and `rm`. The optional `timeout_secs` argument defaults to 30 seconds and is limited to 1–300 seconds. The command stdin is empty, so commands that read stdin (such as `cat`) receive EOF. Completion markers are plain text on the same output channel; the command cannot read them through stdin. Background jobs left running with `&` may write into later command results. Sessions expire after the configured idle timeout and close when the MCP process exits.

The most recent failure is held in memory until another failure or process exit. Successful calls do not clear it. Nonzero remote command exit codes are recorded with their output. Command text and credentials are not recorded, but output from a failed remote command may be included and can contain sensitive data. Output is truncated at 64 KiB.

## 알 수 없는 호스트 키 승인

1. `open_session`을 호출했을 때 `Unknown server key (<알고리즘> SHA256:...)` 오류가 나오면, 서버 키를 아직 신뢰하지 않은 상태입니다.
2. 대상 서버에 접속해 `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`를 실행하고 지문을 직접 확인합니다. 오류 메시지의 지문을 그대로 복사하는 것은 확인이 아닙니다.
3. `trust_host_key`에 `server`와 직접 확인한 `fingerprint`를 전달합니다. 관측된 키의 지문과 일치할 때만 키가 현재 사용자의 `~/.ssh/known_hosts`에 추가됩니다. 파일이 없으면 디렉터리와 파일은 각각 권한 `0700`과 `0600`으로 생성됩니다.
4. `open_session`을 다시 호출합니다.

이 확인은 인증 없이 SSH 핸드셰이크만 수행합니다. 서버 키가 변경되어 `Server key CHANGED` 오류가 발생한 경우에는 승인 대상이 아니며, `trust_host_key`로도 거부됩니다.

## HTTP mode

`ssh-mcp --http 127.0.0.1:8787 --token-file /absolute/path/to/tokens.txt` serves MCP over streamable HTTP at `http://127.0.0.1:8787/mcp`. With no arguments the server still uses stdio, as before. `--token-file` is required with `--http`, and `--token-file` without `--http` is an error. The server refuses to start with a bad token file. `--help` lists the options.

Token file: one client per line, `label:token`. The label is 1 to 32 characters from `A-Z`, `a-z`, `0-9`, `_`, and `-`. The token is at least 32 printable ASCII characters. Blank lines and `#` comments are allowed. Duplicate labels or tokens are rejected. Restrict the file with `chmod 600`; the server refuses to start if group or others have any access.

```text
laptop:REPLACE_WITH_A_RANDOM_TOKEN_OF_AT_LEAST_32_CHARACTERS
```

Generate a token with, for example, `openssl rand -hex 32`.

Every request to `/mcp` must send `Authorization: Bearer <token>`. A missing or unknown token gets `401 Unauthorized` with an empty body. `GET /healthz` returns `200 ok` without authentication and reveals nothing else.

Each MCP session gets its own server handler, with its own open SSH sessions and last-failure record, so one client cannot use or see another client's SSH sessions or `debug` output. Closing an MCP session drops its handler and closes its SSH connections. Each authenticated request writes one stderr line with the client label, for example `ssh-mcp: http client=laptop method=POST`. Tokens, host passwords, and keys are never logged.

Binding `0.0.0.0` or `[::]` is allowed but logs a warning. The bearer token is then the only protection. The server speaks plain HTTP, so for remote use put it behind a TLS reverse proxy and a firewall.

## Security

Anyone who can call this MCP's tools can run arbitrary remote commands with the permissions of a registered SSH account. There is no command allowlist or per-command confirmation. Do not register a root account; use a dedicated, restricted account with only the permissions the MCP needs, and register only approved hosts.

By default this server uses MCP over stdio and does not listen for network connections. With `--http` it listens on the address you give, and every `/mcp` request must carry a valid bearer token (see HTTP mode). Publishing this repository on GitHub does not by itself expose the running MCP process. Access depends on who can invoke the configured local process and on the credentials in the local, Git-ignored `host.json`.

## Build and test

Requires Rust 1.89 or later and Cargo. From the repository directory:

```powershell
cargo build --release --locked
cargo test --locked
```

The release executable is `target\release\ssh-mcp.exe` on Windows. After building from the repository root, copy the example registry beside it:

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
