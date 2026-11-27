# fuse-box

`fuse-box` is a remote FUSE workspace mapper, push-down execution proxy, and isolated cloud sandbox runtime for running unmodified cloud coding agents (such as Claude Code) against a developer's local PC without full repository mirroring.

For the complete architectural rationale and edge-case matrix, see [`docs/fuse-remote-exec-design.md`](docs/fuse-remote-exec-design.md) and the language-agnostic wire specification in [`docs/protocol-v1.md`](docs/protocol-v1.md).

---

## Architecture

1. **Cloud Sandbox / Guest Layer (`fusebox-sandbox`, `fusebox-fused`, `proxy-bash`)**:
   - **`fusebox-fused`**: Runs **outside** the untrusted agent process boundary, mounting `/workspace` via `/dev/fuse` (`go-fuse/v2`). Implements single-RTT `open_read`/`write_all` for small files, a 1 MiB unwindowed large-file slurp guard (`EFBIG`), pre-write optimistic `mtime` checks (`ESTALE`), monotonic-clock attribute/directory/negative caching, and synthetic Linux `/proc` + `/sys` overlays populated from the user's PC metrics.
   - **`proxy-bash`**: Drop-in shell and `PATH` shim (`bash`, `sh`, `git`, `rg`, `dotnet`, `npm`, `prettier`, `ps`, `kill`, `uname`, `df`, `free`, `nproc`, `date`, etc.). Routes metadata/toolchain/hardware commands (`git`, `rg`, builds, Python/Node scripts) to the Host PC at process granularity while virtualizing system info and mapping session-only Virtual PIDs (`vPID`).
   - **Pluggable Sandbox Drivers (`internal/sandbox`)**:
     - `namespace` (default on Linux): Unprivileged/privileged `CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWUTS | CLONE_NEWIPC` + `pivot_root` + portable `~/.claude` whitelist sync + BPF `seccomp` filter (blocking `mount`, `ptrace`, `kexec`, `io_uring_*`, and `socket(AF_VSOCK, ...)`).
     - `oci` (`kiri`, `docker`, `podman`): Launches hardened containers via **Kiri** (`kiri` CLI or `~/.kiri/run/docker.sock` / `KIRI_SOCKET`), Docker, or Podman with `--cap-drop=ALL`, `no-new-privileges`, custom seccomp profile, cgroup limits, and bind-mounted `/workspace` + control socket.
     - `firecracker`: Per-session microVM config, Jailer argv, and `vsock` guest init adapter (with [`scripts/build-firecracker-rootfs.sh`](scripts/build-firecracker-rootfs.sh)).
2. **Multiplexed Tunnel Layer (`internal/transport`, `protocol/v1`)**:
   - Single long-lived WebSocket (`ws://` over Tailscale/WireGuard or `wss://` over `cc-desk-tunnel`) carrying concurrent JSON-RPC 2.0 calls, streaming process output, `fsnotify` invalidation events, TCP port forwards (web dev servers, LSP, HTTP MCP, JTAG GDB servers), `rpc.cancel`, and write/exec `idempotency_key` reconciliation.
   - Designed so Track B (a Rust `fuser` + `tokio` daemon or host agent) can interoperate against [`docs/protocol-v1.md`](docs/protocol-v1.md) without changing the peer.
3. **Host Agent (`fusebox-agent` / `fusebox-agent.exe`)**:
   - Runs on the user's PC (Windows, Linux, or macOS; compiles with `CGO_ENABLED=0`).
   - Enforces bidirectional path confinement, Windows NTFS reserved device names (`CON`, `NUL`, `COM1`), illegal character checks, case-collision detection, two-step case-only renames (`a.cs` -> `A.cs`), and staging temp-file + `fsync` + atomic rename writes.
   - Runs commands via Git Bash or PowerShell 7 on Windows (or `bash` on POSIX) with full process-tree termination (`taskkill /T /F` on Windows, `-pgid` on POSIX), three-layer policy enforcement (path/template config, structural argv filter, fail-closed `on_read`/`on_write`/`on_exec` plugin hooks, hardware flash approval tier), secret scrubbing, and real-time pure-Go SQLite audit logging exportable to DuckDB.

---

## Build

```bash
# Build Linux cloud sandbox & FUSE binaries
CGO_ENABLED=0 go build -o dist/fusebox-sandbox ./cmd/fusebox-sandbox
CGO_ENABLED=0 go build -o dist/fusebox-fused   ./cmd/fusebox-fused
CGO_ENABLED=0 go build -o dist/proxy-bash      ./cmd/proxy-bash
CGO_ENABLED=0 go build -o dist/fusebox-agent   ./cmd/fusebox-agent
CGO_ENABLED=0 go build -o dist/fusebox-bench   ./cmd/fusebox-bench

# Cross-compile standalone Windows Host Agent (zero CGO dependencies)
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o dist/fusebox-agent.exe ./cmd/fusebox-agent
```

---

## Quickstart

### 1. Start `fusebox-agent` on the User PC

```bash
# Windows PowerShell or Linux/macOS
export FUSEBOX_TOKEN="replace-with-strong-random-token"
./dist/fusebox-agent serve \
  --listen 127.0.0.1:8765 \
  --root /path/to/your/project \
  --audit-db ./fusebox-audit.db
```

### 2. Run Cloud Code Inside an Isolated Sandbox on the Server

```bash
export FUSEBOX_TOKEN="replace-with-strong-random-token"

# Linux namespace + pivot_root + BPF seccomp sandbox (forwards host localhost:5173 into sandbox)
./dist/fusebox-sandbox \
  --driver namespace \
  --server ws://127.0.0.1:8765/v1/tunnel \
  --proxy-bash ./dist/proxy-bash \
  --forward 5173:5173 \
  -- claude

# Or using Kiri / Docker OCI container runtime
./dist/fusebox-sandbox \
  --driver kiri \
  --oci-image node:22-bookworm-slim \
  --server ws://100.64.0.10:8765/v1/tunnel \
  --proxy-bash ./dist/proxy-bash \
  -- claude
```

### 3. Export SQLite Audit Log for DuckDB Analytics

```bash
./dist/fusebox-agent audit-export \
  --audit-db ./fusebox-audit.db \
  --out ./fusebox-audit.jsonl \
  --print-duckdb-sql
```

---

## Testing & Relay Latency Benchmarks

```bash
# Run unit + live /dev/fuse + namespace/seccomp E2E integration tests
go test -v -race ./...

# Run 0ms / 100ms / 200ms simulated relay RTT benchmark
go run ./cmd/fusebox-bench --files 40
```
