# Fuse-Box User & Operator Guide

This guide walks through building, configuring, running, auditing, and troubleshooting `fuse-box` across a **User Local PC** (Windows, macOS, or Linux) and a **Cloud Linux Host**.

---

## 1. Prerequisites

- **Build Machine**: Go `1.22+` (`CGO_ENABLED=0` static builds; no C compiler or SQLite C headers required).
- **Cloud Sandbox Host**:
  - Linux kernel `5.15+` (`6.x` recommended) with `/dev/fuse` enabled.
  - For `--driver namespace` (also the `--driver auto` fallback): unprivileged user namespaces enabled (`kernel.unprivileged_userns_clone=1`) or `CAP_SYS_ADMIN`, plus `python3`/`bash` on the base host rootfs.
  - For `--driver kiri` / `docker` / `podman`: Kiri (`kiri` CLI or `~/.kiri/run/docker.sock` / `KIRI_SOCKET`), Docker, or Podman installed.
  - For `--driver firecracker`: `/dev/kvm`, `firecracker`, `jailer`, `mkfs.ext4`, a Linux `vmlinux` kernel image, and a rootfs built via `scripts/build-firecracker-rootfs.sh`.
- **User Local PC (`fusebox-agent`)**:
  - Windows 10/11 (Git Bash or PowerShell 7 recommended), macOS, or Linux.
  - Private network connectivity between the Cloud Host and User PC (e.g., **WireGuard**, **ZeroTier**, SSH reverse tunnel, or a TLS `wss://` relay).

---

## 2. Building Binaries

Build all Linux cloud binaries and cross-compile the standalone Windows Host Agent from the repository root:

```bash
mkdir -p dist

# Linux binaries (Cloud Host + Guest tools)
CGO_ENABLED=0 go build -o dist/fusebox-agent       ./cmd/fusebox-agent
CGO_ENABLED=0 go build -o dist/fusebox-relay       ./cmd/fusebox-relay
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

> **Security Tip**: Always bind `--listen` to `127.0.0.1` (when using SSH/TLS reverse tunnels) or your private WireGuard/ZeroTier/LAN interface IP, never `0.0.0.0` on an untrusted network. `FUSEBOX_TOKEN` is required. Public-internet client IPs are denied even with a valid token unless you add them via `allowed_sources` / `--allow-source`.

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
- Outbound internet connections (`curl https://1.1.1.1`) and unforwarded host ports fail immediately (`ENETUNREACH` / `ECONNREFUSED`), while forwarded ports (`127.0.0.1:5173`) tunnel cleanly to your PC's `127.0.0.1:5173`. `--forward 5173:5173` works from LAN / WireGuard / ZeroTier peers with the default policy (token still required); you do not need `--allow-all-local-ports` for that setup.

---

## 4. Choosing & Configuring Sandbox Backends

### 4.1 Linux Namespace Backend (`--driver namespace`)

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
- To check a round trip from Linux or WSL with Bash and GNU coreutils, set `HOST_WORKSPACE` to the local path of a disposable directory served by the Windows agent, `FUSEBOX_SERVER` to its reachable tunnel URL, and `FUSEBOX_TOKEN` to the matching token. From the repository root, run `FUSEBOX_OCI_USERNS=host bash scripts/smoke-kiri.sh`. The check compares bytes read back from the Windows directory with the expected output. Binaries default to `./dist`. Set `FUSEBOX_BIN_DIR` to override.

For the same task with a live Claude Code provider, install Python 3 and set `FUSEBOX_CLAUDE_BIN` to a Linux Claude binary compatible with the image and `FUSEBOX_CLAUDE_SETTINGS` to the Windows settings file as seen by WSL. The script binds Claude read-only and uses `--ai-proxy` to keep the API credentials outside the container while leaving its network mode at `none`. When the settings omit `ANTHROPIC_BASE_URL`, the proxy uses `https://api.anthropic.com`. The Linux launcher must be able to reach the provider. For a trusted provider on a private address, opt in with `FUSEBOX_AI_PROXY_ALLOW_PRIVATE=1`. Use a disposable host workspace and a host policy with `strict_templates: true` and `allowed_templates: []` for this file-only task.

Ready-made wrappers for `--oci-network none` + `--ai-proxy` (with a mainstream provider allowlist), forwards-only, proxy+forwards, and `--oci-network bridge` live under [`examples/fusebox-modes/`](../examples/fusebox-modes/). See that directory's `README.md` and `fusebox-modes.yaml`.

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
| `--listen` | `127.0.0.1:8765` | TCP address to bind WebSocket server (`/v1/tunnel`). Use a WireGuard/ZeroTier/LAN interface IP for overlay access; do not bind `0.0.0.0` on an untrusted network. |
| `--root` | `.` | Host project directory confined and mapped to guest `/workspace`. |
| `--token` | `$FUSEBOX_TOKEN` | Shared Bearer token required on WebSocket handshake (startup refuses empty token unless `--allow-insecure-no-token` is set). |
| `--allow-insecure-no-token` | `false` | Opt-out permitting unauthenticated local debugging without `--token` / `$FUSEBOX_TOKEN`. |
| `--policy` | `""` | Path to YAML security policy file (uses built-in defaults when omitted). |
| `--strict-policy` | `false` | Require every pushed-down command to match `allowed_templates` and block inline eval (`python3 -c`, `node -e`). |
| `--allow-all-local-ports` | `false` | Permit `--forward` tunneling to any localhost TCP port, ignoring `allowed_ports`. Does not admit public-internet sources. |
| `--allow-source` | repeatable | Extra CIDR or IP allowed to open the tunnel (in addition to the LAN/private default). |
| `--disable-session-home-isolation` | `false` | Opt-out of isolating per-session host `HOME` / `USERPROFILE` / `APPDATA` / `TMP` on pushed-down commands. |
| `--disable-pkg-guard` | `false` | Opt-out allowing `pip --user` and global `npm`/`pnpm`/`yarn`/`bun` installs during `task` phase. |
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

### 5.2 `fusebox-agent connect` (Reverse-Connect Mode)

Use `connect` when the PC is behind NAT or a firewall (including WSL2 NAT mode) and cannot accept inbound connections. All workspace, policy, audit, and approval flags from `serve` apply identically; `--token` / `$FUSEBOX_TOKEN` is always required.

| Flag | Default | Description |
|---|---|---|
| `--server` | `$FUSEBOX_SERVER` | Reverse endpoint printed by `fusebox-sandbox --listen` (`wss://<vps>:8765/v1/reverse`) or `fusebox-relay` (`wss://<vps>:8765/v1/relay/agent`). |
| `--server-fingerprint` | `$FUSEBOX_SERVER_FINGERPRINT` | Pin the remote leaf TLS certificate SHA-256 (`sha256:<hex>`). Required for self-signed `wss://`. |
| `--device` | sanitized hostname (`$FUSEBOX_DEVICE`) | Device identifier registered with `fusebox-relay` (`[A-Za-z0-9._-]+`, 1..64 chars). |
| `--workspace` | sanitized `--root` folder name (`$FUSEBOX_WORKSPACE`) | Workspace identifier registered with `fusebox-relay` (`[A-Za-z0-9._-]+`, 1..64 chars). |
| `--require-tls` | `false` | Refuse plaintext `ws://` even to loopback or private LAN addresses. |
| `--allow-insecure-ws` | `false` | Opt-out allowing plaintext `ws://` to non-private (public) addresses (unsafe). |

Plaintext `ws://` is allowed silently for loopback, allowed with a warning when every resolved IP (including internal DNS lookups) falls in private/LAN ranges (`10/8`, `172.16/12`, `192.168/16`, `169.254/16`, `100.64/10`, `fc00::/7`, `fe80::/10`), and refused for public addresses unless `--allow-insecure-ws` is set.

### 5.2.1 `fusebox-relay` (Multi-Device / Multi-Session Reverse Relay)

Run `fusebox-relay` on a cloud VPS to accept persistent outbound tunnels from multiple PCs/workspaces on one public TLS port while allowing multiple local `fusebox-sandbox` sessions to attach concurrently to the same or different workspaces:

```bash
# On VPS (single public TLS port for agents; local-only attach/list on 127.0.0.1:8766 or unix:///run/fusebox-relay.sock)
fusebox-relay serve --agent-listen 0.0.0.0:8765 --attach-listen 127.0.0.1:8766 --token "$FUSEBOX_TOKEN"

# On Windows/macOS/Linux PCs (no inbound port needed)
fusebox-agent connect \
  --server wss://<vps>:8765/v1/relay/agent \
  --server-fingerprint sha256:<hex> \
  --device win-pc --workspace repo-a \
  --token "$FUSEBOX_TOKEN" --root D:\projects\repo-a

# On VPS: inspect online targets and attach one or more concurrent sandboxes
fusebox-relay list --token "$FUSEBOX_TOKEN"
fusebox-sandbox --driver kiri --oci-network none \
  --server "ws://127.0.0.1:8766/v1/relay/attach?target=win-pc/repo-a" \
  --token "$FUSEBOX_TOKEN" -- claude
```

| Flag (`serve`) | Default | Description |
|---|---|---|
| `--agent-listen` | `0.0.0.0:8765` | Public address serving **only** `/v1/relay/agent`. |
| `--attach-listen` | `127.0.0.1:8766` | Local-only address serving `/v1/relay/attach` and `/v1/relay/list` (`127.0.0.1:<port>`, `[::1]:<port>`, or `unix:///path/to.sock`; non-loopback TCP is refused by default). When using `unix://`, attach with `--server "ws+unix:///path/to.sock:/v1/relay/attach?target=<device>/<workspace>"`. |
| `--allow-non-loopback-attach` | `false` | Opt-in allowing `--attach-listen` on a non-loopback TCP address (unsafe unless isolated by firewall/VPN). |
| `--tls` | `true` | Serve `--agent-listen` over TLS (reuses/creates `~/.config/fusebox/listen-{cert,key}.pem` unless `--tls-cert`/`--tls-key` are set). |
| `--token` | `$FUSEBOX_TOKEN` | Shared Bearer token (auto-generated if omitted and no `--device-tokens-file`/`--attach-token` is set). |
| `--attach-token` | `--token` (`$FUSEBOX_ATTACH_TOKEN`) | Optional distinct Bearer token for local attach and `fusebox-relay list`. |
| `--device-tokens-file` | `""` | Optional JSON (`{"macbook":"tok1","win-pc/repo-a":"tok2"}`) or `key=token` file for per-device / per-target tokens. |
| `--grace-period` | `60s` | Offline hold window (`state=reconnecting`) for PC sleep/wake before pruning the target slot. |
| `--ping-interval` | `25s` | WebSocket keepalive ping interval on agent tunnels. |
| `--max-agents`, `--max-sandboxes` | `256`, `256` | Connection caps for registered targets and concurrent attached sandboxes. |

Subcommand `fusebox-relay list [--attach-addr http://127.0.0.1:8766 | unix:///path] [--token ...] [--json]` lists registered targets, online/reconnecting state, and active session counts.

### 5.3 `fusebox-agent audit-export`

| Flag | Default | Description |
|---|---|---|
| `--audit-db` | `fusebox-audit.db` | Source SQLite audit database file. |
| `--out` | `fusebox-audit.jsonl` | Destination JSONL file for DuckDB ingestion. |
| `--print-duckdb-sql` | `true` | Print ready-to-run DuckDB SQL queries to stdout. |

### 5.4 `fusebox-sandbox`

| Flag | Default | Description |
|---|---|---|
| `--driver` | `auto` | Sandbox backend: `auto` (probes `docker -> kiri -> podman -> namespace`), `kiri`, `docker`, `podman`, `oci`, `namespace`, or `firecracker`. **Production / daily use targets `kiri`, `docker`, `podman`, or `firecracker`**; `namespace` is primarily intended for automated testing, CI, and containerless fallback (fixed `CLONE_NEWNET` without external internet egress). See [`docs/comparison.md`](comparison.md) for driver trade-offs and a command-by-command comparison with `cc-desk-tunnel`. |
| `--server` | `ws://127.0.0.1:8765/v1/tunnel` | Host Agent or Relay attach WebSocket URL (`ws://`, `wss://`, or `ws+unix:///path/to.sock:/v1/relay/attach?target=...`). Mutually exclusive with `--listen`. |
| `--listen` | `""` | Reverse-connect mode: listen on `ADDR` (e.g. `0.0.0.0:8765`) for an outbound `fusebox-agent connect` on `/v1/reverse`. Generates a one-time session token if `--token` is omitted and prints a copy-pasteable `fusebox-agent connect` command. |
| `--listen-tls` | `true` | Serve `--listen` over TLS (`wss://`). Automatically creates and reuses a persistent self-signed ECDSA cert in `~/.config/fusebox/listen-{cert,key}.pem` unless `--tls-cert`/`--tls-key` are supplied. |
| `--tls-cert`, `--tls-key` | `""` | Optional PEM certificate and private key for `--listen`. |
| `--token` | `$FUSEBOX_TOKEN` | Tunnel Bearer authentication token. |
| `--session` | auto `sess-<uuid>` | Explicit session ID (useful for deterministic log correlation). |
| `--state-dir` | `$TMPDIR/fusebox-sessions` | Host directory storing per-session mounts, shims, and chroots. |
| `--proxy-bash` | auto-detected | Path to `proxy-bash` binary. |
| `--claude-dir` | `""` | Optional host `~/.claude` directory synced via portable whitelist into session-private `/home/sandbox/.claude` (`CLAUDE.md`, `settings.json`, `agents/`, `commands/` — never `.credentials.json` or `sessions/`, never live bind-mounted; strips Windows-only `CLAUDE_CODE_USE_POWERSHELL_TOOL` automatically). |
| `--mount-host-agents` | `true` | Default host-agent reuse: automatically discover host-installed coding agent binaries/version directories (e.g. `~/.local/share/claude`, `~/.local/share/cursor-agent`, `~/.bun`, companion Node runtime) and bind-mount them **read-only** into executable `/opt/fusebox/agents/<name>` while creating symlinks under session-private `/home/sandbox/.local/bin`. Never mounts host `$HOME` or live `~/.claude`; validates host `noexec` and userns/UID execute permissions. |
| `--agent-bind` | repeatable | Explicitly bind a host-installed agent directory or binary read-only as `NAME=HOST_PATH` under `/opt/fusebox/agents/<name>` (e.g. `--agent-bind claude=/home/box/.local/share/claude`). Rejects `$HOME`, `/tmp`, and `noexec`/unreadable paths. |
| `--seccomp` | `true` | Enable BPF/OCI seccomp syscall filter. |
| `--memory-mb` | `2048` | Memory limit in MiB (OCI / Firecracker). |
| `--cpus` | `2.0` | CPU limit (OCI / Firecracker). |
| `--forward` | repeatable | Forward sandbox `127.0.0.1:<localPort>` -> Host PC `127.0.0.1:<remotePort>` (`PORT` or `LOCAL:REMOTE`). |
| `--oci-image` | `debian:bookworm-slim` | Container image for OCI drivers. |
| `--oci-socket` | `""` | Explicit Docker/Kiri Unix socket path. |
| `--oci-network` | `none` | OCI network mode (`none` keeps container network isolated). |
| `--oci-userns` | auto | OCI user namespace mode (`keep-id` on Podman, `host` on Kiri, omitted on Docker unless explicitly set so vanilla Docker Engine works out of the box). |
| `--oci-user` | current `uid:gid` | Explicit container `uid[:gid]` passed via `--user` for OCI/Kiri runs. |
| `--bind` | repeatable | Bind-mount a host directory or file (`HOST:GUEST[:ro\|rw]`) into both `oci`/`kiri` and `namespace` sandboxes (useful for staging read-only Node/agent CLIs). |
| `--phase` | `task` (`task` \| `setup`) | Initial execution venue phase (`task` defaults to host push-down; `setup` keeps execution in container). Dynamic override via `FUSEBOX_PHASE` or `ctrl.sock` `set_venue_config`. |
| `--agent-prefix` | repeatable | Extra AI agent filesystem prefix kept inside container (supplementing `/home/sandbox`). |
| `--host-local-prefix` | repeatable | Host-local filesystem prefix routed to `fusebox-agent` even when referencing host paths. |
| `--host-local-tool` | repeatable | Host-local executable name forced to execute via `fusebox-agent`. |
| `--keep-state-dir` | `false` | Retain the session state directory after exit for debugging (default removes it once FUSE unmounts cleanly). |
| `--inject-agent-guide` | `false` | Append a compact pointer to read-only `/opt/fusebox/AGENT_GUIDE.md` into session-private `/home/sandbox/.claude/CLAUDE.md`. |
| `--print-agent-prompt` | `false` | Connect to `fusebox-agent`, print the generated capability-aware `AGENT_GUIDE.md` to stdout, and exit. |
| `--ai-proxy` | `false` | Enable the sandbox-external allowlisted AI API reverse proxy so `--oci-network none` containers can call the AI API while keeping real API keys outside the sandbox (auto-reads `ANTHROPIC_BASE_URL` / `ANTHROPIC_AUTH_TOKEN` from `--claude-dir/settings.json` and replaces container tokens with `fusebox-proxy-managed`). |
| `--ai-proxy-upstream` | from `--claude-dir` or `https://api.anthropic.com` | Explicit upstream AI API base URL (implies `--ai-proxy`). |
| `--ai-proxy-port` | `18080` | Container loopback TCP port exposed for `--ai-proxy` (`http://127.0.0.1:<port>`). |
| `--ai-proxy-allow-host` | repeatable | Additional allowlisted upstream hostname for `--ai-proxy`. |
| `--ai-proxy-header` | repeatable | Header injected outside the sandbox as `KEY=VALUE` or `KEY=env:ENV_VAR` (replaces container auth headers). |
| `--ai-proxy-allow-private` | `false` | Opt-in allowing `--ai-proxy` upstream to resolve to private/LAN/CGNAT IPs (blocked by default to prevent SSRF). |
| `--fc-bin` | `$PATH` `firecracker` | Path to `firecracker` VMM binary. |
| `--fc-jailer` | `$PATH` `jailer` | Path to `jailer` binary. |
| `--fc-allow-unjailed` | `false` | Permit unjailed Firecracker launch when `jailer` is unavailable. |
| `--fc-kernel` | `""` | Path to Firecracker `vmlinux` kernel image. |
| `--fc-rootfs` | `""` | Path to Firecracker ext4 rootfs image. |
| `--simulated-rtt` | `0` | Artificial RTT injection on guest tunnel client. |

#### Default Mode: Reusing VPS/WSL Host-Installed Agent CLIs Inside Kiri / Namespace Containers

Rather than reinstalling Claude Code, Codex, Cursor Agent, or Agy inside every Kiri container image, install and upgrade them once on the Linux VPS/WSL host and keep `--mount-host-agents` enabled (the default):

- **Process stays inside the sandbox**: `claude` executes inside Kiri/Namespace (never directly on the host), so it still only sees `/workspace` (FUSE) and `/home/sandbox`.
- **Read-only narrow version binds**: `fusebox-sandbox` resolves the real version/package directory (such as `~/.local/share/claude` or `~/.local/share/cursor-agent`, plus `~/.nvm/versions/node/<ver>` when a JS entrypoint requires Node) and mounts it `:ro` under executable `/opt/fusebox/agents/<name>` (never under `noexec` `/tmp`, never binding host `$HOME`).
- **Session-isolated `HOME` and `.claude`**: `HOME` remains `/home/sandbox`, each session gets its own writable `/home/sandbox/.claude` seeded once via `--claude-dir` (live-binding `~/.claude` onto `/home/sandbox/.claude` is rejected to prevent lock contention and history corruption), and symlinks are staged into `/home/sandbox/.local/bin` on `PATH` right after `/opt/fusebox/shims`.
- **Permission check under userns / `--oci-user`**: When running under a different container UID or `--userns private`, ensure the host agent directory is world-readable/executable (`chmod -R a+rX ~/.local/share/claude`). Upgrades happen on the VPS host (or against a writable install in `--phase setup`).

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

Create a `policy.yaml` file and pass `--policy ./policy.yaml` to `fusebox-agent serve`.

### 6.1 How to allow a port or a source

Defaults (no `policy.yaml` needed for a typical LAN / WireGuard / ZeroTier setup):

- `FUSEBOX_TOKEN` is still required.
- Tunnel clients from loopback, RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local, IPv6 ULA (`fc00::/7`), and CGNAT/overlay `100.64.0.0/10` are allowed.
- Those peers may `--forward` any **localhost** TCP port on the host PC (`127.0.0.1` / `::1`). Non-loopback dial targets stay denied.
- Public-internet client IPs are denied (HTTP 403) even with a valid token.

```mermaid
flowchart TD
  conn[WebSocket connect] --> token{"FUSEBOX_TOKEN valid?"}
  token -->|no| unauth["401 unauthorized"]
  token -->|yes| src{"Source IP is LAN/private or allowed_sources?"}
  src -->|no| forbid["403 forbidden"]
  src -->|yes| up[Tunnel up]
  net["net.open host:port"] --> dest{"Destination is loopback?"}
  dest -->|no| denynet["EACCES"]
  dest -->|yes| src2{"Peer source allowed?"}
  src2 -->|no| denynet
  src2 -->|yes| allports{"allow_all_local_ports?"}
  allports -->|yes| allow["Allow forward"]
  allports -->|no| listed{"allowed_ports non-empty?"}
  listed -->|no| allow
  listed -->|yes| inlist{"port in allowed_ports?"}
  inlist -->|yes| allow
  inlist -->|no| denynet
```

The handshake checks the token first, then the client IP. Port forwards only dial loopback on the host PC, and an empty `allowed_ports` list means "any localhost port for an already-allowed (LAN) peer." A non-empty `allowed_ports` list is a whitelist for every peer.

**Allow extra ports** (restrict the LAN default to a whitelist — typical Vite/MCP ports):

```yaml
allowed_ports:
  - 3000
  - 3333
  - 5173
  - 8080
```

**Allow an extra source** (public jump host, TLS relay, or a one-off WAN IP) without turning on all ports for the world:

```yaml
allowed_sources:
  - "203.0.113.10/32"
allowed_ports:
  - 5173
```

Equivalent flags (no file):

```bash
./dist/fusebox-agent serve \
  --listen 10.8.0.2:8765 \
  --root /path/to/project \
  --allow-source 203.0.113.10/32
```

**Allow any localhost port** for peers that can already connect (overrides a whitelist):

```yaml
allow_all_local_ports: true
```

or `--allow-all-local-ports`. This does **not** admit public-internet sources.

**Turn off the LAN default** (only loopback plus `allowed_sources`):

```yaml
allow_lan_sources: false
allowed_sources:
  - "10.8.0.0/24"
```

To allow *any* IPv4 source (still requires `FUSEBOX_TOKEN`; still do not bind `0.0.0.0` on an untrusted network):

```yaml
allowed_sources:
  - "0.0.0.0/0"
  - "::/0"
```

### 6.2 Full `policy.yaml` example

Pass the file as `--policy ./policy.yaml`:

```yaml
# Require every pushed-down command to match an entry in allowed_templates.
# Default is false (non-strict interactive dev mode); enable true or --strict-policy for hardened lock-down.
strict_templates: false

# Explicitly block inline eval flags (node -e/--eval, python3 -c) even when strict_templates is false.
block_inline_eval: false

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
# Empty list denies all guest env vars unless allow_all_env_vars: true.
allow_all_env_vars: false
allowed_env_vars:
  - "CI"
  - "TERM"
  - "NO_COLOR"
  - "RUST_LOG"
  - "GOOS"
  - "GOARCH"
  - "NODE_ENV"
  - "PYTHONPATH"
  - "VIRTUAL_ENV"
  - "PIP_TARGET"
  - "TZ"

# Optional exec-venue overrides (see docs/exec-venue-policy.md).
exec_venue:
  default_phase: "task"
  ai_agent_prefixes: ["/opt/node", "/opt/claude"]
  container_only_tools: ["apt", "apt-get", "dpkg", "systemctl", "claude", "codex", "agy", "cursor-agent"]
  host_local_tools: ["vivado", "xsdb", "openocd", "dfu-util", "pyocd", "esptool", "esptool.py"]
  host_local_prefixes: ["/opt/Xilinx", "C:\\Xilinx"]
  isolate_session_home: true
  allow_global_pkg_install: false

# LAN/private/overlay sources are allowed by default. Public IPs need an explicit CIDR.
allow_lan_sources: true
allowed_sources: []
# Restrict which Host PC localhost TCP ports can be dialed via --forward.
# Empty allowed_ports + LAN source = any localhost port (typical --forward 5173:5173).
# A non-empty list is a whitelist for every allowed peer.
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
| `HTTP 403` on `fusebox-sandbox` startup | Client IP is not loopback/LAN/overlay and is not in `allowed_sources` | Connect over WireGuard/ZeroTier/LAN, bind `--listen` to that interface IP, or add `--allow-source CIDR` / `allowed_sources` in `policy.yaml`. Do not bind `0.0.0.0` on an untrusted network. |
| `EFBIG (file too large)` when reading a file in `/workspace` | File exceeds 1 MiB unwindowed sequential slurp guard | Inspect or slice the file via a pushed-down command (`python3`, `head`, `dd`, `rg`) instead of reading the entire file over FUSE. |
| `ESTALE (stale file handle)` on file save | File was modified concurrently on the Host PC since the agent last read it | Re-read `/workspace/<file>` to refresh cached `mtime_ns` and re-apply the edit. |
| `EACCES: command requires interactive approval` | Command matched a `require_approval: true` template (e.g., `openocd`, `dfu-util`, `esptool.py`) and the approval channel denied it (no TTY, no webhook, timeout, or operator said no) | Start `fusebox-agent` with `--approval-mode tty` (interactive terminal), or `--approval-mode webhook --approval-webhook-url ...`; see section 5.1. |
| `SyncClaudeGlobalDir` conflict error | Both host `~/.claude/<file>` and sandbox copy changed during the same session | Reconcile the conflicting file manually or use a clean `--state-dir` / omit `--claude-dir`. |
| WSL2 `fusebox-sandbox` times out connecting to Windows `fusebox-agent.exe` (`172.19.0.1`) | Windows Firewall blocks inbound traffic from the WSL2 NAT `vEthernet (WSL)` interface, and WSL2 `127.0.0.1` is isolated in NAT mode | Use reverse-connect (`fusebox-sandbox --listen ...` on WSL2 + `fusebox-agent.exe connect --server wss://<wsl-ip>:<port>/v1/reverse ...` on Windows — zero firewall changes needed), or add a scoped firewall rule / `networkingMode=mirrored`. |
| Kiri `--oci-network bridge` container cannot reach host gateway `172.17.0.1` or external internet (connections time out) | Installing `docker.io` alongside `kiri-lite` creates a `docker0` bridge on `172.17.0.0/16` ahead of `kiri0` in `ip route`, sets `iptables -P FORWARD DROP` with `DOCKER-FORWARD` rules that drop `kiri0` packets, and binds NAT `MASQUERADE` to `!docker0` instead of `!kiri0` | Disable `docker.service` / `docker.socket` / `containerd.service`, delete `docker0` (`sudo ip link del docker0`), clear the stale `DOCKER-USER`/`DOCKER-FORWARD` jumps + set `sudo iptables -P FORWARD ACCEPT`, ensure `MASQUERADE` for `172.17.0.0/16 ! -o kiri0`, and restart `kiri.service`. |
| `claude` fails inside Kiri with `--dangerously-skip-permissions cannot be used with root/sudo privileges` | `fusebox-sandbox` was launched as `root` without `--oci-user`, so the container runs as UID `0` | Run `fusebox-sandbox` under a non-root VPS user granted Kiri access (`sudo kiri host-access <user>`), pass `--oci-user <uid>:<gid>`, or use `--permission-mode acceptEdits --allowedTools "Read,Edit,Bash"`. |
| `fusebox-agent connect` returns `EOF` every few seconds to a VPS `--listen` port | Cloud security group blocks the `--listen` TCP port, while a local TUN proxy (e.g. Mihomo/Clash fake-IP `198.18.x.x`) accepts the local TCP SYN before closing on upstream timeout | Open the `--listen` TCP port in the VPS cloud security group, or tunnel via `ssh -L 127.0.0.1:18765:127.0.0.1:8765 <vps>` and connect to `wss://127.0.0.1:18765/v1/reverse` with the same `--server-fingerprint`. |
| `claude` ignores outer `ANTHROPIC_BASE_URL` env var or fails with `ENOTFOUND` on VPS | `~/.claude/settings.json`'s `env.ANTHROPIC_BASE_URL` overrides shell exports, and LAN-only API gateways (e.g. `192.168.x.x` internal DNS) are unreachable from public VPS DNS | Point `settings.json`'s `env.ANTHROPIC_BASE_URL` at a VPS-reachable URL (via Tailscale, SSH reverse forward to the Kiri bridge gateway `172.17.0.1`, or an external HTTPS gateway). |
| `fs.stat` fails with `EINVAL: control character in "...\r"` | A script or command string piped from Windows PowerShell to Linux retained CRLF (`\r\n`) endings, so the guest requested a path ending in `\r` | Strip `\r` (`tr -d '\r'`) when staging Linux shell scripts from Windows, or keep LF endings (`\n`). |
| `mkdir /tmp/fusebox-sessions/sess-...: permission denied` when switching from `root` to a non-root user | Older builds shared `/tmp/fusebox-sessions` across users (`root:root 0755`) | Upgrade to builds with per-UID default state directories (`/tmp/fusebox-sessions-<uid>`), or pass `--state-dir` explicitly. |

---

## 10. Production VPS Setup Guide (Headless Ubuntu + Kiri + Reverse-Connect)

Verified end-to-end on Ubuntu 26.04 LTS (`x86_64`) + `kiri-lite` v0.2.2 + Windows 11 `fusebox-agent.exe connect` + Claude Code (`--mount-host-agents=true`):

1. **Install `kiri-lite` (headless engine, ~2.7 MB) and Docker CLI on the VPS**:
   ```bash
   # Enable user_allow_other so Kiri containers can read FUSE mounts owned by a non-root user
   grep -q '^user_allow_other' /etc/fuse.conf || echo 'user_allow_other' | sudo tee -a /etc/fuse.conf

   # Install kiri-lite (.deb) and the docker CLI client
   curl -fLO https://github.com/libracoder/kiri/releases/download/v0.2.2/kiri-lite_0.2.2_amd64.deb
   sudo dpkg -i kiri-lite_0.2.2_amd64.deb || sudo apt-get install -f -y
   sudo apt-get update && sudo apt-get install -y docker-cli || sudo apt-get install -y docker.io

   # Important: if docker.io was installed, stop dockerd/containerd, remove docker0, and clean up
   # docker.io's iptables FORWARD DROP / DOCKER-FORWARD rules so kiri0 (172.17.0.0/16) has full egress.
   sudo systemctl disable --now docker.service docker.socket containerd.service 2>/dev/null || true
   sudo ip link del docker0 2>/dev/null || true
   sudo iptables -P FORWARD ACCEPT
   sudo iptables -D FORWARD -j DOCKER-USER 2>/dev/null || true
   sudo iptables -D FORWARD -j DOCKER-FORWARD 2>/dev/null || true
   sudo iptables -t nat -D POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE 2>/dev/null || true
   sudo iptables -t nat -C POSTROUTING -s 172.17.0.0/16 ! -o kiri0 -j MASQUERADE 2>/dev/null || \
     sudo iptables -t nat -A POSTROUTING -s 172.17.0.0/16 ! -o kiri0 -j MASQUERADE
   sudo ln -sf /run/kiri/docker.sock /var/run/docker.sock
   sudo systemctl restart kiri
   ```

2. **Create a non-root VPS user (recommended)** so Kiri containers and Claude Code do not run as UID `0`:
   ```bash
   sudo useradd -m -s /bin/bash user01
   sudo mkdir -p /home/user01/.ssh && sudo cp /root/.ssh/authorized_keys /home/user01/.ssh/
   sudo chown -R user01:user01 /home/user01/.ssh && sudo chmod 700 /home/user01/.ssh && sudo chmod 600 /home/user01/.ssh/authorized_keys
   sudo kiri host-access user01
   ```

3. **Install Claude Code once on the VPS host** (reused read-only inside Kiri via default `--mount-host-agents=true`):
   ```bash
   # As user01
   curl -fsSL https://claude.ai/install.sh | bash
   export PATH="$HOME/.local/bin:$PATH"
   kiri pull debian:bookworm-slim
   ```

4. **Start `fusebox-sandbox` on the VPS in reverse-connect mode** (persists its self-signed cert in `~/.config/fusebox/listen-{cert,key}.pem` and prints the fingerprint + copy-paste command; add `--ai-proxy` to keep `--oci-network none` and hold API keys outside the container):
   ```bash
   # As user01 (zero internet egress inside Kiri; real API key injected outside container via --ai-proxy)
   fusebox-sandbox \
     --driver kiri \
     --oci-image debian:bookworm-slim \
     --oci-network none \
     --ai-proxy \
     --inject-agent-guide \
     --claude-dir "$HOME/.claude" \
     --listen 0.0.0.0:8765 \
     --token "$FUSEBOX_TOKEN" \
     -- claude
   ```

5. **Connect from Windows / macOS / Linux PC (no inbound port or firewall change required)**:
   ```powershell
   fusebox-agent.exe connect `
     --server wss://<vps-host>:8765/v1/reverse `
     --server-fingerprint sha256:<printed-by-sandbox> `
     --token "$env:FUSEBOX_TOKEN" `
     --root C:\path\to\project `
     --audit-db .\fusebox-audit.db
   ```
   *(If port `8765` is not open in the cloud firewall, add `-L 127.0.0.1:18765:127.0.0.1:8765` to your SSH command and dial `wss://127.0.0.1:18765/v1/reverse` with the same `--server-fingerprint`.)*
