# Fuse-Box User & Operator Guide

This guide walks through building, configuring, running, auditing, and troubleshooting `fuse-box` across a **User Local PC** (Windows, macOS, or Linux) and a **Cloud Linux Host**.

---

## 1. Prerequisites

- **Build Machine**: Go `1.22+` (`CGO_ENABLED=0` static builds; no C compiler or SQLite C headers required).
- **Cloud Sandbox Host**:
  - Linux kernel `5.15+` (`6.x` recommended) with `/dev/fuse` enabled.
  - For `--driver namespace` (default): unprivileged user namespaces enabled (`kernel.unprivileged_userns_clone=1`) or `CAP_SYS_ADMIN`, plus `python3`/`bash` on the base host rootfs.
  - For `--driver kiri` / `docker` / `podman`: Kiri (`kiri` CLI or `~/.kiri/run/docker.sock` / `KIRI_SOCKET`), Docker, or Podman installed.
  - For `--driver firecracker`: `/dev/kvm`, `firecracker`, `jailer`, `mkfs.ext4`, a Linux `vmlinux` kernel image, and a rootfs built via `scripts/build-firecracker-rootfs.sh`.
- **User Local PC (`fusebox-agent`)**:
  - Windows 10/11 (Git Bash or PowerShell 7 recommended), macOS, or Linux.
  - Private network connectivity between the Cloud Host and User PC (e.g., **Tailscale**, **WireGuard**, SSH reverse tunnel, or a TLS `wss://` relay).

---

## 2. Building Binaries

Build all Linux cloud binaries and cross-compile the standalone Windows Host Agent from the repository root:

```bash
mkdir -p dist

# Linux binaries (Cloud Host + Guest tools)
CGO_ENABLED=0 go build -o dist/fusebox-agent       ./cmd/fusebox-agent
CGO_ENABLED=0 go build -o dist/fusebox-sandbox     ./cmd/fusebox-sandbox
CGO_ENABLED=0 go build -o dist/fusebox-fused       ./cmd/fusebox-fused
CGO_ENABLED=0 go build -o dist/proxy-bash          ./cmd/proxy-bash
CGO_ENABLED=0 go build -o dist/fusebox-guest-agent ./cmd/fusebox-guest-agent
CGO_ENABLED=0 go build -o dist/fusebox-bench       ./cmd/fusebox-bench

# Windows Host Agent (zero CGO dependencies)
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o dist/fusebox-agent.exe ./cmd/fusebox-agent

# macOS Host Agent (Apple Silicon)
GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -o dist/fusebox-agent-darwin-arm64 ./cmd/fusebox-agent
```

---

## 3. End-to-End Quickstart

### Step 1: Generate a Shared Tunnel Token

Generate a random shared secret and set `FUSEBOX_TOKEN` on **both** machines (prefer passing via environment variable rather than CLI flags so it does not appear in `ps` listings on the host):

```bash
export FUSEBOX_TOKEN="$(openssl rand -hex 32)"
```

### Step 2: Start `fusebox-agent` on Your Local PC

**Linux / macOS:**

```bash
export FUSEBOX_TOKEN="<your-shared-token>"
./dist/fusebox-agent serve \
  --listen 100.64.0.10:8765 \
  --root /Users/alice/projects/my-app \
  --audit-db ./fusebox-audit.db
```

**Windows (PowerShell 7):**

```powershell
$env:FUSEBOX_TOKEN = "<your-shared-token>"
.\dist\fusebox-agent.exe serve `
  --listen 100.64.0.10:8765 `
  --root D:\Projects\my-app `
  --audit-db .\fusebox-audit.db
```

> **Security Tip**: Always bind `--listen` to `127.0.0.1` (when using SSH/TLS reverse tunnels) or your private Tailscale/WireGuard interface IP (`100.x.y.z`), never `0.0.0.0` on an untrusted LAN.

### Step 3: Launch an Isolated Cloud Session on the Linux Server

`fusebox-sandbox` connects to `fusebox-agent`, mounts `/workspace` via FUSE **outside** the sandbox, installs `proxy-bash` shims, optionally syncs portable `~/.claude` files, starts the sandbox, binds forwarded TCP ports inside the sandbox network namespace, and runs your agent command:

```bash
export FUSEBOX_TOKEN="<your-shared-token>"

./dist/fusebox-sandbox \
  --driver namespace \
  --server ws://100.64.0.10:8765/v1/tunnel \
  --proxy-bash ./dist/proxy-bash \
  --claude-dir ~/.claude \
  --forward 5173:5173 \
  --forward 3333:3333 \
  -- claude
```

To verify interactively before launching an AI agent, pass `bash` as the command:

```bash
./dist/fusebox-sandbox \
  --driver namespace \
  --server ws://100.64.0.10:8765/v1/tunnel \
  --proxy-bash ./dist/proxy-bash \
  -- bash
```

Inside that sandboxed shell:
- `ls -la /workspace` lists your local PC project directory on demand.
- `git status` and `rg TODO` execute directly on your local PC via `proxy-bash` push-down.
- `cat /proc/cpuinfo` and `free -h` reflect your local PC's CPU model and RAM.
- `ps aux` shows **only** processes started within this session (mapped to virtual PIDs `>= 2000`).
- Outbound internet connections (`curl https://1.1.1.1`) and unforwarded host ports fail immediately (`ENETUNREACH` / `ECONNREFUSED`), while forwarded ports (`127.0.0.1:5173`) tunnel cleanly to your PC's `127.0.0.1:5173`.

---

## 4. Choosing & Configuring Sandbox Backends

### 4.1 Linux Namespace Backend (`--driver namespace`, Default)

Best for fast startup (`< 100 ms`) on Linux cloud VMs without requiring Docker or `/dev/kvm`:
- Isolates `user`, `net`, `cgroup`, `mnt`, `pid`, `uts`, and `ipc` namespaces.
- Read-only system root via `pivot_root`, private `/tmp` and `/home/sandbox`, `no_new_privs`, and BPF `seccomp` (blocking `mount`/`fsopen`/`fsmount`/`move_mount`, `ptrace`, `io_uring_*`, and `AF_VSOCK`).

### 4.2 OCI Container Backend (`--driver kiri`, `docker`, or `podman`)

Runs the agent inside a root-readonly, capability-dropped, network-isolated container:

```bash
./dist/fusebox-sandbox \
  --driver kiri \
  --oci-userns host \
  --oci-image debian:bookworm-slim \
  --oci-network none \
  --memory-mb 4096 \
  --cpus 4 \
  --server ws://100.64.0.10:8765/v1/tunnel \
  --proxy-bash ./dist/proxy-bash \
  -- /bin/ls /workspace
```

- On Linux the Kiri service listens on `/run/kiri/docker.sock`. Run `kiri version` in the same Linux distribution and as the same user that will launch FuseBox. Both client and server versions should appear.
- Kiri 0.2.2 shares its Linux host's user namespace. The example spells out the default with `--oci-userns host`. Run it in a dedicated VM when you need a separate host boundary. For a coding agent, select an image containing Claude Code and provide an API route reachable from the container. The default network mode `none` is suitable for offline tasks.
- For OCI sessions launched by an ordinary Linux user, the distro's `/etc/fuse.conf` needs an active `user_allow_other` line so the runtime can bind the FUSE mount. Keep the session directory under a private directory, e.g. pass `--state-dir "$(mktemp -d)"`. The smoke script creates a private directory automatically.
- To check a round trip, set `HOST_WORKSPACE` to the WSL path of a disposable directory served by the Windows agent, `FUSEBOX_SERVER` to its reachable tunnel URL, and `FUSEBOX_TOKEN` to the matching token. From the repository root, run `FUSEBOX_OCI_USERNS=host bash scripts/smoke-kiri.sh`. The check compares bytes read directly from the Windows directory with the expected output. Binaries default to `./dist`; set `FUSEBOX_BIN_DIR` to override.

For the same task with a live Claude Code provider, set `FUSEBOX_CLAUDE_BIN` to an executable Linux Claude binary compatible with the image and `FUSEBOX_CLAUDE_SETTINGS` to the Windows settings file as seen by WSL. The script stages the binary and the selected provider settings in a private temporary session home. For a remote provider set `FUSEBOX_OCI_NETWORK=bridge` explicitly and ensure the endpoint is reachable from that network. Use a disposable host workspace and a host policy with `strict_templates: true` and `allowed_templates: []` for this file-only task.

### 4.3 Firecracker MicroVM Backend (`--driver firecracker`)

Provides hardware-virtualized KVM isolation on bare-metal or nested-virtualization Linux hosts.

1. **Build the read-only ext4 guest rootfs image** (requires `dist/fusebox-fused`, `dist/proxy-bash`, and `dist/fusebox-guest-agent`):

```bash
sudo SIZE_MB=512 ./scripts/build-firecracker-rootfs.sh ./dist ./dist/fusebox-rootfs.ext4
```

2. **Launch the jailed microVM session**:

```bash
./dist/fusebox-sandbox \
  --driver firecracker \
  --fc-bin /usr/bin/firecracker \
  --fc-jailer /usr/bin/jailer \
  --fc-kernel /var/lib/firecracker/vmlinux \
  --fc-rootfs ./dist/fusebox-rootfs.ext4 \
  --memory-mb 2048 \
  --cpus 2 \
  --server ws://100.64.0.10:8765/v1/tunnel \
  -- claude
```

- `fusebox-sandbox` stages `vmlinux`, read-only `rootfs.ext4`, and an ephemeral per-session writable `scratch.ext4` into the `jailer` chroot and executes guest commands over `AF_VSOCK` port `5000`.
- Starting Firecracker without `jailer` is refused unless `--fc-allow-unjailed` is explicitly passed for local debugging.

#### Zero-NIC mode: `vsock` bridges + `virtiofsd` (KVM hosts)

Firecracker microVMs never get a network interface (`network-interfaces` is always empty). Instead, the host bridges everything over `AF_VSOCK`:

| Channel | Default vsock port | Direction | Purpose |
|---|---|---|---|
| Exec RPC | `5000` | host -> guest | `fusebox-guest-agent` runs commands inside the microVM. |
| Control socket | `5001` | guest -> host | Guest `/opt/fusebox/run/ctrl.sock` is relayed to the host `ctrl.sock`, so `proxy-bash` works with no NIC. |
| Authenticating tunnel | `5002` | guest -> host | Guest loopback TCP (e.g. `127.0.0.1:8765`) is relayed to the host, which injects the Bearer token. The guest never holds `FUSEBOX_TOKEN`. |

- Enable the guest side with `fusebox-guest-agent` flags: `--bridge-control` (or `--control-sock PATH` / `--control-vsock-port N`) for the control socket, and `--tunnel-listen 127.0.0.1:8765 [--tunnel-vsock-port N]` for the tunnel. With no flags it only serves exec on port `5000`.
- Optionally export `/workspace` through a host-side `virtiofsd` share instead of a guest FUSE mount by setting `SessionSpec.VirtiofsdBin` / `SessionSpec.WorkspaceHostMount` (library-level options in `internal/sandbox`; there is no `fusebox-sandbox` CLI flag for them yet). `Instance.Stop` tears down the vsock bridges, `virtiofsd`, and its socket.
- Needs `/dev/kvm`, `firecracker`, `jailer`, and (for the share) a `virtiofsd` binary on the host. Verified by unit tests only; a live KVM run needs bare-metal or nested virtualization.

---

## 5. CLI Reference

### 5.1 `fusebox-agent serve` (Default Subcommand)

| Flag | Default | Description |
|---|---|---|
| `--listen` | `127.0.0.1:8765` | TCP address to bind WebSocket server (`/v1/tunnel`). |
| `--root` | `.` | Host project directory confined and mapped to guest `/workspace`. |
| `--token` | `$FUSEBOX_TOKEN` | Shared Bearer token required on WebSocket handshake. |
| `--policy` | `""` | Path to YAML security policy file (uses built-in defaults when omitted). |
| `--audit-db` | `""` | SQLite database file path for real-time WAL audit logging. |
| `--read-only` | `false` | Reject all mutating file RPCs (`EACCES`). |
| `--windows-semantics` | `false` (auto `true` on Windows) | Enforce NTFS reserved names, illegal chars, and case-insensitivity on POSIX hosts. |
| `--filter-system-files` | `true` | Hide `desktop.ini` and `Thumbs.db` from `fs.list_dir` responses. |
| `--simulated-rtt` | `0` | Inject artificial round-trip delay (e.g. `100ms`) for WAN relay testing. |
| `--approval-mode` | `auto` | Channel for `RequireApproval` operations (hardware flashing such as `openocd`/`esptool.py`, deletions when `require_delete_approval` is set): `deny`, `tty`, `webhook`, `desktop`, `command`, or `auto` (webhook if a URL is set > `--approval-command` > interactive terminal when stdin is a TTY > deny). Fails closed. |
| `--approval-timeout` | `1m` | Per-prompt timeout; expiry denies. |
| `--approval-webhook-url` | `""` (`$FUSEBOX_APPROVAL_WEBHOOK_URL`) | HTTP(S) endpoint that receives approval requests and returns the decision. |
| `--approval-webhook-token` | `""` (`$FUSEBOX_APPROVAL_WEBHOOK_TOKEN`) | Bearer token sent to the webhook. |
| `--approval-webhook-secret` | `""` (`$FUSEBOX_APPROVAL_WEBHOOK_SECRET`) | HMAC-SHA256 secret for the `X-Fusebox-Signature` header. |
| `--approval-command` | `""` | Custom approval helper executable (request JSON on stdin; exit `0` approves). Never run through a shell. |

Approval prompts are scrubbed first: host paths are normalized to `/workspace` and secrets are redacted. Example:

```bash
./dist/fusebox-agent serve --root ./proj \
  --approval-mode webhook \
  --approval-webhook-url https://approvals.example.com/fusebox \
  --approval-webhook-secret "$HMAC_SECRET"
```

### 5.2 `fusebox-agent audit-export`

| Flag | Default | Description |
|---|---|---|
| `--audit-db` | `fusebox-audit.db` | Source SQLite audit database file. |
| `--out` | `fusebox-audit.jsonl` | Destination JSONL file for DuckDB ingestion. |
| `--print-duckdb-sql` | `true` | Print ready-to-run DuckDB SQL queries to stdout. |

### 5.3 `fusebox-sandbox`

| Flag | Default | Description |
|---|---|---|
| `--driver` | `namespace` | Backend: `namespace`, `oci`, `kiri`, `docker`, `podman`, or `firecracker`. |
| `--server` | `ws://127.0.0.1:8765/v1/tunnel` | Host Agent WebSocket URL (`ws://` or `wss://`). |
| `--token` | `$FUSEBOX_TOKEN` | Tunnel Bearer authentication token. |
| `--session` | auto `sess-<uuid>` | Explicit session ID (useful for deterministic log correlation). |
| `--state-dir` | `$TMPDIR/fusebox-sessions` | Host directory storing per-session mounts, shims, and chroots. |
| `--proxy-bash` | auto-detected | Path to `proxy-bash` binary. |
| `--claude-dir` | `""` | Optional host `~/.claude` directory synced via portable whitelist (`CLAUDE.md`, `settings.json`, `agents/`, `commands/`, `hooks/` — never `.credentials.json` or `sessions/`). |
| `--seccomp` | `true` | Enable BPF/OCI seccomp syscall filter. |
| `--memory-mb` | `2048` | Memory limit in MiB (OCI / Firecracker). |
| `--cpus` | `2.0` | CPU limit (OCI / Firecracker). |
| `--forward` | repeatable | Forward sandbox `127.0.0.1:<localPort>` -> Host PC `127.0.0.1:<remotePort>` (`PORT` or `LOCAL:REMOTE`). |
| `--oci-image` | `debian:bookworm-slim` | Container image for OCI drivers. |
| `--oci-socket` | `""` | Explicit Docker/Kiri Unix socket path. |
| `--oci-network` | `none` | OCI network mode (`none` keeps container network isolated). |
| `--oci-userns` | auto | OCI user namespace mode. Defaults to `keep-id` on Podman, `host` on Kiri, and `private` on Docker. |
| `--fc-bin` | `$PATH` `firecracker` | Path to `firecracker` VMM binary. |
| `--fc-jailer` | `$PATH` `jailer` | Path to `jailer` binary. |
| `--fc-allow-unjailed` | `false` | Permit unjailed Firecracker launch when `jailer` is unavailable. |
| `--fc-kernel` | `""` | Path to Firecracker `vmlinux` kernel image. |
| `--fc-rootfs` | `""` | Path to Firecracker ext4 rootfs image. |
| `--simulated-rtt` | `0` | Artificial RTT injection on guest tunnel client. |

### 5.4 Standalone `fusebox-fused` (Advanced / Custom Sandboxes)

Use `fusebox-fused` directly when integrating with an external sandbox manager:

```bash
./dist/fusebox-fused \
  --server ws://100.64.0.10:8765/v1/tunnel \
  --mount /mnt/fusebox/workspace \
  --control-sock /mnt/fusebox/run/ctrl.sock \
  --vproc-dir /mnt/fusebox/vproc \
  --forward 5173:5173
```

Inside your custom sandbox, bind-mount `/mnt/fusebox/workspace` to `/workspace`, `/mnt/fusebox/run` read-only to `/opt/fusebox/run`, prepend the `proxy-bash` shim directory to `PATH`, and export:
- `FUSEBOX_WORKSPACE=/workspace`
- `FUSEBOX_CONTROL_SOCK=/opt/fusebox/run/ctrl.sock`

### 5.5 Interactive PTY / TUI Mode (`proxy-bash --pty`)

By default `proxy-bash` uses fast pipe mode (separate stdout/stderr) so agent automation is unaffected. Interactive tools get a real host pseudo-terminal (`exec.start` with `pty: {rows, cols, term}`; Linux/macOS `/dev/ptmx`, Windows ConPTY) in three cases:

- A known interactive tool (`gdb`, `lldb`, `dlv`, `vim`, `htop`, `less`, `psql`, ...) is run while **both** stdin and stdout are terminals.
- You force it with `proxy-bash --pty -c '...'` or `FUSEBOX_FORCE_PTY=1`.
- You run bare `proxy-bash` on a terminal inside `/workspace`, which opens an interactive host `bash -i`.

```bash
proxy-bash --pty -c 'gdb ./build/firmware.elf'   # debugger on the host, TTY in the sandbox
FUSEBOX_FORCE_PTY=1 proxy-bash -c 'node inspect app.js'
```

The local terminal is switched to raw mode, keystrokes are streamed as stdin, window changes are forwarded as `exec.resize`, and `Ctrl-C` interrupts the host process tree. PTY output is merged (stdout and stderr are not separate) and still passes through the same host-path/secret scrubbing and policy checks.

### 5.6 Track B: Rust Guest Daemon (`rust/`)

`rust/` holds drop-in Rust (`fuser` + `tokio`) builds of `fusebox-fused` and `proxy-bash` that speak the same wire protocol as the Go binaries and work against the unmodified Go `fusebox-agent`. Use them in memory-constrained sandboxes; they accept the same flags and `ctrl.sock` traffic is interchangeable with the Go versions.

```bash
cd rust && cargo build --release        # target/release/{fusebox-fused,proxy-bash}
FUSEBOX_TOKEN=... ./target/release/fusebox-fused \
  --server ws://100.64.0.10:8765/v1/tunnel --mount /workspace \
  --control-sock /opt/fusebox/run/ctrl.sock --vproc-dir /tmp/fusebox-vproc
```

Requires Rust 1.75+; at runtime `/dev/fuse` and `fusermount3`. See [`rust/README.md`](../rust/README.md) for the architecture and the footprint table.

---

## 6. Security Policy Configuration (`--policy`)

Create a `policy.yaml` file and pass `--policy ./policy.yaml` to `fusebox-agent serve`:

```yaml
# Require every pushed-down command to match an entry in allowed_templates.
strict_templates: true

# Block file/directory deletions unless an approval callback authorizes them.
require_delete_approval: false

# Longest-prefix path access rules (virtual /workspace-relative paths):
# "rw" (read-write), "ro" (read-only), or "deny" (invisible / EACCES).
path_rules:
  - prefix: "/"
    access: "rw"
  - prefix: "/.env"
    access: "deny"
  - prefix: "/secrets"
    access: "deny"
  - prefix: "/vendor"
    access: "ro"

# Environment variables permitted to cross from sandbox proxy-bash to the Host PC.
allowed_env_vars:
  - "CI"
  - "TERM"
  - "NO_COLOR"
  - "RUST_LOG"
  - "GOFLAGS"
  - "CGO_ENABLED"
  - "GOOS"
  - "GOARCH"
  - "NODE_ENV"
  - "PYTHONPATH"
  - "TZ"

# Restrict which Host PC localhost TCP ports can be dialed via --forward.
allow_all_local_ports: false
allowed_ports:
  - 3000
  - 3333
  - 5173
  - 8080

# Layer-2 structural command templates.
allowed_templates:
  - name: "git"
    executable: "git"
    denied_flags: ["--upload-pack", "-c"]
  - name: "rg"
    executable: "rg"
  - name: "go"
    executable: "go"
    allowed_subcommands: ["build", "test", "vet", "list", "mod", "fmt"]
  - name: "npm"
    executable: "npm"
    allowed_subcommands: ["test", "run", "ci"]
  - name: "node-scripts-only"
    executable: "node"
    denied_flags: ["-e", "--eval", "-p", "--print"]
  - name: "python-scripts-only"
    executable: "python3"
    denied_flags: ["-c"]
  - name: "openocd-flash"
    executable: "openocd"
    require_approval: true

# Layer-3 external fail-closed plugin hooks (optional).
hooks:
  timeout_ms: 3000
  on_read: ""
  on_write: ""
  on_exec: "/usr/local/bin/fusebox-exec-hook"
```

### Writing a Layer-3 Plugin Hook (`on_read`, `on_write`, `on_exec`)

Each hook executable receives a JSON payload on `stdin`:

```json
{
  "hook": "on_exec",
  "session_id": "sess-9a1f2c3d",
  "path": "",
  "cwd": "/workspace",
  "executable": "go",
  "argv": ["go", "test", "./..."],
  "raw_command": "go test ./..."
}
```

And writes a single JSON decision object to `stdout` (exit code `0`):

```json
{
  "allow": true,
  "reason": "",
  "rewrite_command": ""
}
```

Any non-zero exit status, malformed JSON, or execution exceeding `timeout_ms` **fails closed** (`EACCES`). Note that literal host root paths in `path`, `cwd`, `argv`, and `raw_command` are normalized to `/workspace` before the hook runs.

---

## 7. SQLite Audit Logging & DuckDB Analytics

When `--audit-db ./fusebox-audit.db` is supplied to `fusebox-agent serve`, every mutating file operation, policy denial, port tunnel open, and pushed-down command is logged in real time (without logging file contents, with secrets automatically redacted to `[REDACTED]`, and with host root paths normalized to `/workspace`).

Export the SQLite log to JSONL and run analytical queries in DuckDB:

```bash
./dist/fusebox-agent audit-export \
  --audit-db ./fusebox-audit.db \
  --out ./fusebox-audit.jsonl \
  --print-duckdb-sql
```

Example DuckDB session:

```sql
CREATE OR REPLACE VIEW audit AS
  SELECT * FROM read_json_auto('fusebox-audit.jsonl');

-- Operation volume, denials, and latency p95
SELECT category, operation, result,
       count(*) AS calls,
       round(avg(duration_ms), 2) AS avg_ms,
       quantile_cont(duration_ms, 0.95) AS p95_ms
FROM audit
GROUP BY 1, 2, 3
ORDER BY calls DESC;

-- Inspect denied operations
SELECT ts_iso, session_id, category, operation, path, command, error
FROM audit
WHERE result != 'ok'
ORDER BY ts_unix_ms DESC;
```

---

## 8. Running Tests & Relay Latency Benchmarks

```bash
# Full unit + live /dev/fuse + Linux namespace/seccomp/netns E2E test suite
go test -v -race -count=1 ./...

# Track B (Rust guest daemon): format + workspace tests, incl. live Go<->Rust /dev/fuse interop
cargo fmt --manifest-path rust/Cargo.toml --all -- --check
cargo test --manifest-path rust/Cargo.toml --workspace

# Relay latency benchmark at 0ms, 100ms, and 200ms simulated WAN RTT
./dist/fusebox-bench --files 40
```

---

## 9. Troubleshooting

| Symptom | Cause | Resolution |
|---|---|---|
| `mount FUSE ... fusermount: fuse device not found` | `/dev/fuse` missing on cloud host or container | Load `fuse` kernel module (`modprobe fuse`) or expose `/dev/fuse` to the outer host VM. |
| `HTTP 401` on `fusebox-sandbox` startup | Missing or mismatched `FUSEBOX_TOKEN` | Ensure identical `FUSEBOX_TOKEN` on both `fusebox-agent` and `fusebox-sandbox`. |
| `EFBIG (file too large)` when reading a file in `/workspace` | File exceeds 1 MiB unwindowed sequential slurp guard | Inspect or slice the file via a pushed-down command (`python3`, `head`, `dd`, `rg`) instead of reading the entire file over FUSE. |
| `ESTALE (stale file handle)` on file save | File was modified concurrently on the Host PC since the agent last read it | Re-read `/workspace/<file>` to refresh cached `mtime_ns` and re-apply the edit. |
| `EACCES: command requires interactive approval` | Command matched a `require_approval: true` template (e.g., `openocd`, `dfu-util`, `esptool.py`) and the approval channel denied it (no TTY, no webhook, timeout, or operator said no) | Start `fusebox-agent` with `--approval-mode tty` (interactive terminal), or `--approval-mode webhook --approval-webhook-url ...`; see section 5.1. |
| `SyncClaudeGlobalDir` conflict error | Both host `~/.claude/<file>` and sandbox copy changed during the same session | Reconcile the conflicting file manually or use a clean `--state-dir` / omit `--claude-dir`. |
