# fuse-box

`fuse-box` is a remote FUSE workspace mapper, push-down execution proxy, and isolated cloud sandbox runtime for running unmodified cloud coding agents (such as Claude Code) against a developer's local PC without full repository mirroring.

Licensed under the [MIT License](LICENSE). Copyright (c) 2026 Wei Wan.

---

## Documentation

| Document | Audience & Purpose |
|---|---|
| [`docs/architecture-design.md`](docs/architecture-design.md) | **System Architecture & Implementation Design** — trust boundaries, package map, FUSE caching & NTFS semantic bridge, `proxy-bash` routing, sandbox drivers (`namespace`, `oci`, `firecracker`), policy normalization, and audit subsystem. |
| [`docs/user-guide.md`](docs/user-guide.md) | **User & Operator Guide** — static builds (Linux/Windows/macOS), step-by-step quickstart, full CLI flag reference, `policy.yaml` & plugin hook guide, Firecracker rootfs setup, DuckDB audit analytics, and troubleshooting. |
| [`docs/protocol-v1.md`](docs/protocol-v1.md) | **Wire Protocol v1 Specification** — language-agnostic WebSocket JSON-RPC 2.0 protocol for Track A (Go) and Track B (Rust `fuser` + `tokio`) interoperability. |
| [`docs/handoff.md`](docs/handoff.md) | **Session Handoff & Continuation Guide** — current `main` baseline, merged PR summary, critical security invariants, verification commands, and prioritized next milestones. |
| [`rust/README.md`](rust/README.md) | **Track B (Rust) Guest Daemon** — `fuser` + `tokio` `fusebox-fused` and `proxy-bash`, wire-compatibility notes, build/test commands, and binary/RSS footprint table. |
| [`docs/fuse-remote-exec-design.md`](docs/fuse-remote-exec-design.md) | **Original Design & Edge-Case Analysis** — initial problem statement, WAN RTT math, and cross-platform failure-mode matrix. |

---

## Architecture Overview

1. **Cloud Sandbox / Guest Layer (`fusebox-sandbox`, `fusebox-fused`, `proxy-bash`, `fusebox-guest-agent`)**:
   - **`fusebox-fused`**: Runs **outside** the untrusted agent process boundary, mounting `/workspace` via `/dev/fuse` (`go-fuse/v2`). Implements single-RTT `open_read`/`write_all` for small files, a 1 MiB unwindowed large-file slurp guard (`EFBIG`), pre-write optimistic `mtime` checks (`ESTALE`), monotonic-clock attribute/directory/negative caching, and synthetic Linux `/proc` + `/sys` overlays populated from the user's PC metrics.
   - **`proxy-bash`**: Drop-in shell and `PATH` shim (`bash`, `sh`, `git`, `rg`, `dotnet`, `npm`, `prettier`, `ps`, `kill`, `uname`, `df`, `free`, `nproc`, `date`, etc.). Routes metadata/toolchain/hardware commands (`git`, `rg`, builds, Python/Node scripts) to the Host PC at process granularity while virtualizing system info and mapping session-only Virtual PIDs (`vPID`).
   - **Pluggable Sandbox Drivers (`internal/sandbox`)**:
     - `namespace` (auto fallback when Docker/Kiri/Podman are not installed): Persistent per-session `CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWCGROUP` isolation + per-exec `CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWUTS | CLONE_NEWIPC` + `pivot_root` + `SCM_RIGHTS` in-netns TCP port forwarding + portable `~/.claude` whitelist sync + BPF `seccomp` filter (blocking legacy and Linux 5.2+ mount APIs, `ptrace`, `kexec`, `io_uring_*`, and `socket(AF_VSOCK, ...)`). `--driver auto` probes `docker -> kiri -> podman -> namespace`. Firecracker (`--driver firecracker`) stays explicit.
     - `oci` (`kiri`, `docker`, `podman`): Launches hardened containers via **Kiri** (`kiri` CLI or `~/.kiri/run/docker.sock` / `KIRI_SOCKET`), Docker, or Podman with `--network none`, `--userns`, `--read-only` rootfs, `--cap-drop=ALL`, `no-new-privileges`, custom seccomp profile, cgroup limits, and bind-mounted `/workspace` + `:ro` control socket directory.
     - `firecracker`: Jailed per-session microVM (`BuildFirecrackerLaunch` + `jailer`), read-only `rootfs.ext4` + ephemeral writable `scratch.ext4`, and `AF_VSOCK` guest execution daemon (`fusebox-guest-agent` + [`scripts/build-firecracker-rootfs.sh`](scripts/build-firecracker-rootfs.sh)).
2. **Multiplexed Tunnel Layer (`internal/transport`, `internal/protocol`)**:
   - Single long-lived WebSocket (`ws://` over Tailscale/WireGuard or `wss://` over TLS relays) carrying concurrent JSON-RPC 2.0 calls, streaming process output, `fsnotify` invalidation events, TCP port forwards (web dev servers, LSP, HTTP MCP, JTAG GDB servers), `rpc.cancel`, and write/exec `idempotency_key` reconciliation.
3. **Host Agent (`fusebox-agent` / `fusebox-agent.exe`)**:
   - Runs on the user's PC (Windows, Linux, or macOS; compiles with `CGO_ENABLED=0`).
   - Enforces bidirectional path confinement, Windows NTFS reserved device names (`CON`, `NUL`, `COM1`), illegal character checks, case-collision detection, two-step case-only renames (`a.cs` -> `A.cs`), and staging temp-file + `fsync` + atomic rename writes.
   - Runs commands via Git Bash or PowerShell 7 on Windows (or `bash` on POSIX) with full process-tree termination (`taskkill /T /F` on Windows, `-pgid` on POSIX), three-layer policy enforcement (path/template config, structural argv filter, fail-closed `on_read`/`on_write`/`on_exec` plugin hooks, hardware flash approval tier), literal `HostRoot` path normalization, secret scrubbing, and real-time pure-Go SQLite audit logging exportable to DuckDB.

---

## Build

```bash
mkdir -p dist

# Build Linux cloud sandbox, FUSE, and Firecracker guest binaries
CGO_ENABLED=0 go build -o dist/fusebox-sandbox     ./cmd/fusebox-sandbox
CGO_ENABLED=0 go build -o dist/fusebox-fused       ./cmd/fusebox-fused
CGO_ENABLED=0 go build -o dist/proxy-bash          ./cmd/proxy-bash
CGO_ENABLED=0 go build -o dist/fusebox-guest-agent ./cmd/fusebox-guest-agent
CGO_ENABLED=0 go build -o dist/fusebox-agent       ./cmd/fusebox-agent
CGO_ENABLED=0 go build -o dist/fusebox-bench       ./cmd/fusebox-bench

# Cross-compile standalone Windows Host Agent (zero CGO dependencies)
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o dist/fusebox-agent.exe ./cmd/fusebox-agent
```

---

## Quickstart

### 1. Start `fusebox-agent` on the User PC

```bash
export FUSEBOX_TOKEN="replace-with-strong-random-token"
./dist/fusebox-agent serve \
  --listen 127.0.0.1:8765 \
  --root /path/to/your/project \
  --audit-db ./fusebox-audit.db
```

`--listen` defaults to loopback. For WireGuard / ZeroTier / LAN, bind the **interface IP** (for example `10.8.0.2:8765`), not `0.0.0.0` on an untrusted network. `FUSEBOX_TOKEN` is always required. Private/LAN/overlay client IPs are allowed by default; public-internet sources are denied unless you add them in `policy.yaml` (`allowed_sources`) or with `--allow-source`. Typical `--forward 5173:5173` works from those LAN/VPN peers without `--allow-all-local-ports`. See [`docs/user-guide.md`](docs/user-guide.md) section 6.

### 2. Run Cloud Code Inside an Isolated Sandbox on the Server

```bash
export FUSEBOX_TOKEN="replace-with-strong-random-token"

# Linux namespace + pivot_root + netns + BPF seccomp sandbox (forwards host localhost:5173 into sandbox)
./dist/fusebox-sandbox \
  --driver namespace \
  --server ws://127.0.0.1:8765/v1/tunnel \
  --proxy-bash ./dist/proxy-bash \
  --forward 5173:5173 \
  -- claude

# Offline file task with Kiri 0.2.2 inside a dedicated Linux VM.
# This version shares the VM's user namespace.
./dist/fusebox-sandbox \
  --driver kiri \
  --oci-userns host \
  --oci-image debian:bookworm-slim \
  --server ws://100.64.0.10:8765/v1/tunnel \
  --proxy-bash ./dist/proxy-bash \
  -- /bin/ls /workspace
```

### 3. Approval Channel, Interactive PTY/TUI, Firecracker Zero-NIC, and Rust Guest

```bash
# Interactive approval for RequireApproval operations (hardware flashing, deletes). Fails closed.
#   --approval-mode deny|tty|webhook|desktop|command|auto   (default auto)
./dist/fusebox-agent serve --root ./proj --approval-mode tty
./dist/fusebox-agent serve --root ./proj \
  --approval-mode webhook --approval-webhook-url https://approvals.example.com/fusebox

# Interactive debuggers / TUIs get a host PTY (exec.start pty + exec.resize); ConPTY on Windows
proxy-bash --pty -c 'gdb ./a.out'          # or FUSEBOX_FORCE_PTY=1; bare `proxy-bash` on a TTY = host `bash -i`

# Firecracker microVMs run with zero NICs: host vsock bridges (exec 5000, control 5001, tunnel 5002)
# plus optional virtiofsd /workspace share (SessionSpec.VirtiofsdBin / WorkspaceHostMount)
fusebox-guest-agent --bridge-control --tunnel-listen 127.0.0.1:8765     # inside the microVM

# Track B: drop-in Rust (fuser + tokio) fusebox-fused and proxy-bash, ~1.7 MB / 4.7 MB RSS
(cd rust && cargo build --release)
```

See [`docs/user-guide.md`](docs/user-guide.md) sections 4.3 and 5 for flags and [`rust/README.md`](rust/README.md) for Track B.

### 4. Export SQLite Audit Log for DuckDB Analytics

```bash
./dist/fusebox-agent audit-export \
  --audit-db ./fusebox-audit.db \
  --out ./fusebox-audit.jsonl \
  --print-duckdb-sql
```

---

## Testing & Relay Latency Benchmarks

```bash
# Run unit + live /dev/fuse + namespace/seccomp/netns E2E integration tests
go test -v -race -count=1 ./...

# Track B (Rust guest daemon) format check + workspace tests incl. live Go<->Rust /dev/fuse interop
cargo fmt --manifest-path rust/Cargo.toml --all -- --check
cargo test --manifest-path rust/Cargo.toml --workspace

# Run 0ms / 100ms / 200ms simulated relay RTT benchmark
go run ./cmd/fusebox-bench --files 40
```

---

## License

[MIT](LICENSE) — Copyright (c) 2026 Wei Wan.
