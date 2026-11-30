# Fuse-Box Wire Protocol v1 Specification

This document defines the **Fuse-Box v1** multiplexed RPC and streaming protocol between the Cloud Sandbox Guest side (`fusebox-fused` + `proxy-bash` + port relays) and the User PC Host side (`fusebox-agent`).

The protocol is intentionally **language-agnostic** so that:
- **Track A (Go)**: `fusebox-fused` (`go-fuse/v2`), `proxy-bash`, and `fusebox-agent` communicate over `v1`.
- **Track B (Rust)**: A drop-in `fuser` + `tokio` guest daemon or host agent can interoperate with Track A components without changing the peer.

---

## 1. Transport & Multiplexing

- **Carrier**: Single long-lived WebSocket (`ws://` on loopback or private/LAN/Tailscale/vsock networks, or `wss://` over public networks), negotiating subprotocol `fusebox.v1`:
  - **Direct mode** (default): `fusebox-sandbox` / `fusebox-fused` dials `fusebox-agent serve` at `/v1/tunnel`.
  - **Reverse-connect mode (1:1)**: `fusebox-agent connect` dials `fusebox-sandbox --listen` outbound at `/v1/reverse` (no inbound port or firewall exception needed on the PC). The symmetric `Peer` RPC layer runs identically after upgrade; `fusebox-sandbox --listen` defaults to TLS with a persistent self-signed ECDSA certificate (`~/.config/fusebox/listen-{cert,key}.pem`) pinned via `--server-fingerprint`.
  - **Multi-device / multi-session reverse relay (`fusebox-relay`)**: a single public TLS listener serves **only** `/v1/relay/agent` for outbound `fusebox-agent connect` tunnels (sending `X-Fusebox-Device` and `X-Fusebox-Workspace` headers and optional per-device/per-target Bearer tokens). A separate local-only listener (loopback TCP or `unix://`, refusing non-loopback TCP by default) serves `/v1/relay/attach?target=<device>/<workspace>` and `/v1/relay/list`. Multiple concurrent `fusebox-sandbox` sessions can attach to the same `<device>/<workspace>` over one agent WebSocket: the relay transparently prefixes each sandbox's JSON-RPC `id` (and `rpc.cancel` `params.target_id`) with `"c<N>:"`, strips the prefix on response return, routes notifications (`exec.output`, `exec.exit`, `fs.watch_event`, `net.data`, `net.close`) by `session_id`, and rejects cross-sandbox `session_id` hijacking with `EACCES`. On agent disconnect or takeover, attached sandbox sockets are closed so each `fusebox-sandbox` triggers mandatory cache invalidation and `session.open` on reconnect while the relay holds the slot in `reconnecting` state for `grace_period` (default `60s`).
- **Authentication**: Bearer shared token via `Authorization: Bearer <token>` header (or `X-Fusebox-Token`) verified before upgrading or processing session RPCs.
- **Framing**: UTF-8 JSON-RPC 2.0 envelopes inside WebSocket Text messages. Binary payloads (file chunks, process `stdin`/`stdout`/`stderr`, TCP relay chunks) are standard base64-encoded strings inside typed fields (`data`) so every frame remains self-describing, debuggable, and compatible with strict text proxies.
- **Concurrency & Pipelining**: Multiple requests and streams share a single WebSocket concurrently. Long-running `exec` calls never block `fs.stat` or `fs.read_all` requests.
- **Backpressure & Chunk Limits**:
  - Maximum single file read/write chunk (`max_chunk_bytes`): default `262144` (256 KiB).
  - Small-file single-RTT threshold (`small_file_max_bytes`): default `65536` (64 KiB).
  - Unwindowed large-file slurp rejection threshold (`large_file_guard_bytes`): default `1048576` (1 MiB).
  - Command output cap (`max_exec_output_bytes`): default `4194304` (4 MiB) per stream before truncation notice.

---

## 2. Envelope Format

### 2.1 Request Frame (Client -> Server or Server -> Client)

```json
{
  "jsonrpc": "2.0",
  "id": "req-1042",
  "method": "fs.write_all",
  "session_id": "sess-9a1f",
  "idempotency_key": "idem-8f3c91",
  "params": {}
}
```

### 2.2 Response Frame

```json
{
  "jsonrpc": "2.0",
  "id": "req-1042",
  "result": {}
}
```

### 2.3 Error Frame & POSIX Errno Mapping

Errors carry both a JSON-RPC `code`, human-readable `message`, and a structured `errno` name so FUSE and `proxy-bash` return native OS errors rather than custom RPC codes:

```json
{
  "jsonrpc": "2.0",
  "id": "req-1042",
  "error": {
    "code": -32001,
    "message": "file is locked by another process",
    "errno": "EBUSY",
    "retryable": true
  }
}
```

Standard `errno` values:
- `ENOENT`: Path or handle does not exist
- `EEXIST`: File already exists or case-insensitive collision detected (`A.cs` vs `a.cs`)
- `EACCES` / `EPERM`: Denied by policy engine, root confinement, or read-only attribute
- `EBUSY` / `EAGAIN`: Windows mandatory sharing/lock violation (`ERROR_SHARING_VIOLATION`) or `.git/index.lock`
- `EINVAL` / `ENAMETOOLONG`: Reserved Windows device name (`CON`, `NUL`, `COM1`), illegal character, or path > limit
- `EISDIR` / `ENOTDIR` / `ENOTEMPTY`: Directory vs file mismatch or non-empty `rmdir`
- `EFBIG`: Unwindowed read exceeds large-file threshold
- `ESTALE`: Optimistic pre-write `expected_mtime_ns` check failed (host file changed since last read)
- `ENOTCONN` / `EIO`: Tunnel disconnected or host I/O error
- `ENOSPC`: Disk full on host
- `ECANCELED`: Cancelled via `rpc.cancel`
- `ENOTSUP`: Unsupported feature (e.g., extended attributes, special FIFO/socket creation on Windows, or interactive `top`)

### 2.4 Notification / Stream Frame (No `id`)

```json
{
  "jsonrpc": "2.0",
  "method": "exec.output",
  "session_id": "sess-9a1f",
  "params": {
    "exec_id": "exec-77",
    "stream": "stdout",
    "seq": 1,
    "data": "SGVsbG8gd29ybGQK"
  }
}
```

### 2.5 Cancellation (`rpc.cancel`)

Notification `rpc.cancel` with `{"target_id": "req-1042"}` aborts the in-flight operation on the peer and, for `exec.run`, terminates the entire host process tree.

---

## 3. Session & Management RPCs

- `session.open`: Registers or resumes a session (`session_id`, `client_version`, `workspace_mount`). Returns `capabilities` (thresholds, host OS, case-sensitivity, supported shells, `supports_pty`, optional `exec_venue` policy defaults) and initial `host_metrics`.
- `session.close`: Releases all open file handles, kills all session-owned process trees, stops session-owned TCP forwarders, and flushes audit records.
- `session.ping`: Liveness check returning monotonic echo + current `host_metrics`.
- `sys.info`: Queries current host CPU cores, model, total/free RAM, workspace disk usage (`total_bytes`, `free_bytes`), hostname, username, home dir, OS/arch, and IANA timezone / UTC offset.

### Guest Control Socket Ops (`ctrl.sock`)

Inside the sandbox guest runtime, `fusebox-fused` exposes a local Unix domain socket (`ctrl.sock`, newline-delimited JSON) for `proxy-bash`:
- `snapshot`: returns cached `HostMetrics`, active session `exec.list`, virtual workspace mount info, and merged `exec_venue` (`VenueConfig`).
- `kill_vpid`: forwards `exec.signal` for a virtual sandbox PID to host `fusebox-agent`.
- `invalidate_prefix`: invalidates local guest FUSE attr/dir/negative caches under a workspace path prefix.
- `set_venue_config`: dynamically updates active `exec_venue` settings (`default_phase`, `ai_agent_prefixes`, `host_local_prefixes`, `host_local_tools`, `container_only_prefixes`, `container_only_tools`) in `fusebox-fused` without restarting the mount.

### Guest Audit Telemetry Notification (`audit.report`)

Fire-and-forget notification (no `id`) from guest daemons (`fusebox-fused`, `proxy-bash`) reporting virtualized system commands or synthetic `/proc` reads that never became host RPCs:

```json
{
  "jsonrpc": "2.0",
  "method": "audit.report",
  "session_id": "sess-9a1f",
  "params": {
    "category": "sys",
    "operation": "sys.virtual_cmd",
    "path": "/proc/cpuinfo",
    "command": "uname -a",
    "detail": "exit=0",
    "bytes": 128,
    "duration_ms": 2,
    "errno": ""
  }
}
```

- `category`: `"sys"` or `"fs"` (invalid categories are dropped; default `"sys"`).
- `operation`: dotted name; guests may send short names and the host prefixes with `category`.
- Host `fusebox-agent` sanitizes `path`, `command`, `detail`, and `errno` before SQLite persistence.

---

## 4. File Mapping RPCs (`fs.*`)

All guest paths are virtual workspace-relative paths (e.g., `/src/main.go` or `/`). Neither side accepts `..` or raw host drive prefixes over the wire.

- `fs.stat`: `{ "path": "/src/main.go" }` -> `FileAttr` (`path`, `real_name`, `is_dir`, `is_symlink`, `size`, `mode`, `mtime_ns`, `ino_key`).
- `fs.batch_stat`: `{ "paths": ["/a", "/b", "/c"] }` -> `{ "entries": { "/a": FileAttr, "/b": null, ... } }`.
- `fs.list_dir`: `{ "path": "/src", "offset": 0, "limit": 512 }` -> `{ "entries": [DirEntry...], "next_offset": 0, "has_more": false }`.
- `fs.open`: `{ "path": "/data.bin", "flags": "rdonly|wronly|rdwr|append|trunc|create|excl", "mode": 420 }` -> `{ "handle_id": "fh-12", "attr": FileAttr }`.
- `fs.open_read`: Combines `open` + initial chunk read (`max_bytes`) in one RTT: `{ "path": "/a.txt", "max_bytes": 65536 }` -> `{ "handle_id": "fh-13", "attr": FileAttr, "data": "...", "eof": true }`. If `eof` is `true` and `auto_close` is requested, no `fs.close` RTT is needed.
- `fs.read_all`: `{ "path": "/small.json", "max_bytes": 65536 }` -> `{ "attr": FileAttr, "data": "..." }`.
- `fs.read_at`: `{ "handle_id": "fh-12", "offset": 0, "length": 65536 }` -> `{ "data": "...", "eof": false }`.
- `fs.write_all`: `{ "path": "/small.json", "data": "...", "mode": 420, "expected_mtime_ns": 1730000000 }` -> `{ "attr": FileAttr }` (executes temp-file + `fsync` + atomic rename on host; checks `expected_mtime_ns` if non-zero; deduplicated by `idempotency_key`).
- `fs.create`: `{ "path": "/new.txt", "mode": 420, "excl": false }` -> `{ "handle_id": "fh-14", "attr": FileAttr }`.
- `fs.write_at`: `{ "handle_id": "fh-14", "offset": 0, "data": "..." }` -> `{ "written": 1024 }`.
- `fs.flush`: `{ "handle_id": "fh-14" }` -> `{}` (waits for host `fsync`).
- `fs.close`: `{ "handle_id": "fh-14" }` -> `{}`.
- `fs.truncate`: `{ "path": "/a.txt", "size": 0, "expected_mtime_ns": 0 }` -> `{ "attr": FileAttr }`.
- `fs.set_mtime`: `{ "path": "/a.txt", "mtime_ns": 1730000000 }` -> `{ "attr": FileAttr }`.
- `fs.unlink`: `{ "path": "/a.txt" }` -> `{}`.
- `fs.mkdir`: `{ "path": "/sub", "mode": 493 }` -> `{ "attr": FileAttr }`.
- `fs.rmdir`: `{ "path": "/sub" }` -> `{}`.
- `fs.rename`: `{ "old_path": "/a.cs", "new_path": "/A.cs" }` -> `{ "attr": FileAttr }` (performs two-step rename when only casing differs on case-insensitive hosts).
- `fs.read_link`: `{ "path": "/link" }` -> `{ "target": "sub/file.txt" }` (rejects targets escaping workspace root).
- `fs.symlink`: `{ "path": "/link", "target": "sub/file.txt" }` -> `{ "attr": FileAttr }` (rejects targets escaping workspace root).
- `fs.link`: `{ "old_path": "/a.txt", "new_path": "/b.txt" }` -> `{ "attr": FileAttr }` (creates a confined workspace hardlink).
- `fs.set_mode`: `{ "path": "/script.sh", "mode": 493 }` -> `{ "attr": FileAttr }` (persists POSIX execute bit / `0755` across Windows hosts via metadata or host `chmod`).

### Reverse Watch Notification (Host -> Guest)
- `fs.watch_event`: `{ "events": [{ "path": "/src/gen.cs", "op": "create|write|remove|rename" }] }` — triggers immediate guest attribute, directory, and negative cache invalidation.

---

## 5. Push-Down Execution & Process Management RPCs (`exec.*`)

- `exec.start`: Starts or reattaches (by `idempotency_key`) a host process:
  ```json
  {
    "command": "git status --short",
    "argv": ["git", "status", "--short"],
    "cwd": "/subproject",
    "env": { "CI": "1" },
    "shell": "auto|bash|pwsh|none",
    "timeout_ms": 30000,
    "pty": { "rows": 30, "cols": 100, "term": "xterm-256color" }
  }
  ```
  Returns `{ "exec_id": "exec-77", "host_pid": 18420, "reattached": false, "started_at_ns": 1730000000, "pty": true }`.
  - `pty` (optional): runs the command attached to a host pseudo-terminal so interactive debuggers and TUIs (`gdb`, `lldb`, `dlv`, `node inspect`, `python3` REPL, `vim`) see `isatty(0/1/2) == 1`.
    - Linux/macOS: pure-Go `/dev/ptmx` allocation; the child becomes a session leader with the PTY slave as its controlling terminal.
    - Windows 10 1809+: ConPTY (`CreatePseudoConsole`). If ConPTY is unavailable the host silently falls back to pipes and returns `"pty": false`.
    - `rows`/`cols` of `0` default to `24x80`. `term` sets `TERM` (default `xterm-256color` unless the caller's `env` already provides `TERM`).
    - stdout and stderr are merged into a single `exec.output` stream named `stdout`; ANSI/VT escape bytes are passed through unmodified, and multi-byte UTF-8 sequences split across reads are reassembled before sanitization.
    - `exec.stdin` bytes are written to the PTY master (raw keystrokes, e.g. `\u0003` for Ctrl-C). `"eof": true` sends the terminal EOF character (`Ctrl-D`) instead of closing the terminal.
    - Path sanitization, `CheckExec` policy evaluation, secret scrubbing, and audit recording apply identically to PTY and pipe mode.
- `exec.resize`: `{ "exec_id": "exec-77", "rows": 45, "cols": 132 }` — updates the PTY window size (`TIOCSWINSZ` / `ResizePseudoConsole`; the child receives `SIGWINCH` on Unix). Normally sent as a fire-and-forget **notification** (no `id`) on terminal resize; also accepted as a request returning `{ "ok": true }`. Requests for unknown `exec_id` fail with `ENOENT`; for non-PTY processes with `EINVAL`. Notifications never produce a response.
- `exec.status`: Queries status by `exec_id` or `idempotency_key` during reconnect reconciliation (`running`, `exited`, `exit_code`, buffered output offset).
- `exec.stdin`: `{ "exec_id": "exec-77", "data": "...", "eof": false }`.
- `exec.signal`: `{ "exec_id": "exec-77", "signal": "SIGTERM|SIGKILL|SIGINT", "tree": true }` — kills entire host process tree when `tree` is `true`.
  - Windows hosts: every spawned process is assigned (while still suspended) to a dedicated Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and breakaway disabled. `SIGKILL` or `tree: true` calls `TerminateJobObject` (falling back to `taskkill /T /F` if the job could not be created or assigned, e.g. on pre-Windows 8 nested-job restrictions); graceful `SIGINT`/`SIGTERM` without `tree` sends `CTRL_BREAK_EVENT` to the process group (or `Ctrl-C` input for ConPTY sessions). The job handle is closed as soon as the root process exits, so detached grandchildren are always reaped, including when `fusebox-agent.exe` itself crashes.
- `exec.list`: Lists active processes owned **exclusively** by `session_id` so guest `ps` never sees unrelated host user processes.
- Notifications from Host -> Guest:
  - `exec.output`: `{ "exec_id": "exec-77", "stream": "stdout|stderr", "seq": 1, "data": "...", "truncated": false }`
  - `exec.exit`: `{ "exec_id": "exec-77", "exit_code": 0, "signal": "", "cwd": "/subproject", "duration_ms": 142 }` (completion also triggers guest cache invalidation under `cwd`).

---

## 6. TCP Port / Protocol Stream Relay (`net.*`)

Used for forwarding host web dev servers (`localhost:5173`), LSP TCP sockets, HTTP MCP servers, and JTAG GDB servers (`localhost:3333`) over the same WebSocket without opening extra firewall ports:

- `net.open`: `{ "stream_id": "tcp-1", "host": "127.0.0.1", "port": 5173 }` -> `{ "local_addr": "127.0.0.1:5173" }`.
- `net.data` (bidirectional notification): `{ "stream_id": "tcp-1", "data": "..." }`.
- `net.close` (bidirectional notification): `{ "stream_id": "tcp-1", "error": "" }`.
