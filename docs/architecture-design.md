# Fuse-Box System Architecture & Implementation Design

This document describes the **as-built system architecture** of `fuse-box` (Track A Go implementation, `go1.22+`, `CGO_ENABLED=0`), complementing:
- [`docs/fuse-remote-exec-design.md`](fuse-remote-exec-design.md) — original requirements, remote-execution latency trade-offs, and cross-OS edge-case analysis.
- [`docs/protocol-v1.md`](protocol-v1.md) — language-agnostic WebSocket JSON-RPC 2.0 wire specification enabling Track B (`fuser` + `tokio` in Rust) interoperability.
- [`docs/user-guide.md`](user-guide.md) — build, deployment, CLI, policy, and operational guide.
- [`docs/handoff.md`](handoff.md) — session handoff summary, security invariants, and roadmap for continuation.

---

## 1. Design Goals & Trust Boundaries

`fuse-box` lets unmodified cloud coding agents (such as Claude Code) operate on a developer's local PC workspace (Windows, macOS, or Linux) **without cloning or mirroring the repository to the cloud**, while keeping build toolchains, git credentials, and hardware interfaces (`openocd`, JTAG, serial, local dev servers) on the user's PC.

The architecture enforces three strict trust boundaries:

1. **Sandbox Boundary (Cloud Host)**:
   - Untrusted agent processes run inside a per-session sandbox (`namespace`, `oci` [Kiri/Docker/Podman], or `firecracker` microVM).
   - `fusebox-fused` and the WebSocket tunnel run **outside** the untrusted process boundary so a compromised agent process cannot read the tunnel Bearer token, forge arbitrary JSON-RPC frames, or reach host network sockets.
2. **Protocol & Path Boundary (Wire)**:
   - Every filesystem RPC (`fs.*`) exchanges only normalized virtual workspace paths (`/src/main.go`); `..` traversal and host drive prefixes (`C:\`, `\\server\share`) are rejected on both ends.
   - Mutating operations (`fs.write_all`, `fs.create`, `fs.unlink`, `fs.rename`, `exec.start`) carry `session_id` + `idempotency_key` so transient network drops reconcile cleanly without duplicating side effects.
3. **Host Policy & Audit Boundary (User PC)**:
   - `fusebox-agent` confines all file and symlink operations inside `--root`, normalizes literal host-root strings out of policy inputs and audit logs, evaluates a three-layer security policy (`PathRules` -> `CommandTemplate` / `DeniedFlags` -> fail-closed plugin hooks), scrubs secrets, and writes real-time WAL-mode SQLite audit records.

---

## 2. End-to-End Topology

```text
+-----------------------------------------------------------------------------------+
| Cloud Linux Host                                                                  |
|                                                                                   |
|  +-----------------------------------------------------------------------------+  |
|  | Per-Session Sandbox (Namespace+Seccomp | Kiri/Docker/Podman | Firecracker)  |  |
|  |                                                                             |  |
|  |   Cloud Coding Agent (e.g. claude)                                          |  |
|  |     |-- VFS syscalls (/workspace/*) -----------------------+                |  |
|  |     |-- /proc/cpuinfo, /proc/meminfo, /proc/uptime         |                |  |
|  |     |-- PATH shims (bash, sh, git, rg, npm, ps, kill...)   |                |  |
|  |     |     \-> proxy-bash ----------------------------------+--+             |  |
|  |     \-- 127.0.0.1:<port> (inside isolated guest netns) ----+--+--+          |  |
|  +------------------------------------------------------------|--|--|----------+  |
|                                                               v  v  v             |
|   fusebox-sandbox / fusebox-fused (OUTSIDE sandbox boundary)                      |
|     |-- go-fuse/v2 mount + LayeredCache (attr / dir / neg / small-file)           |
|     |-- Unix control socket (/opt/fusebox/run/ctrl.sock, RO dir bind)             |
|     \-- PortForwarder (SCM_RIGHTS in-netns listener -> net.* stream relay)        |
+-----------------------------------------|-----------------------------------------+
                                          |
                        Single WebSocket (ws:// or wss://)
                     Subprotocol: fusebox.v1  Path: /v1/tunnel
                 JSON-RPC 2.0 + Streaming + rpc.cancel + Idempotency
                                          |
+-----------------------------------------v-----------------------------------------+
| User Local PC (Windows / macOS / Linux) — fusebox-agent                           |
|                                                                                   |
|   |-- PathMapper: root confinement, NTFS reserved names, case-collision,          |
|   |               two-step case rename, literal HostRoot sanitization             |
|   |-- PolicyEngine: PathRules + CommandTemplates/DeniedFlags + fail-closed hooks  |
|   |-- File Handlers: staging temp-file + fsync + expected_mtime_ns + rename       |
|   |-- Exec Runner: bash / Git Bash / pwsh, process-tree kill (-pgid / taskkill)   |
|   |-- Watcher: fsnotify -> reverse fs.watch_event cache invalidation              |
|   |-- TCP Relay: net.open / net.data / net.close -> 127.0.0.1:<allowed_port>      |
|   \-- SQLite Audit Logger (modernc.org/sqlite, secret scrubber, DuckDB JSONL)     |
+-----------------------------------------------------------------------------------+
```

---

## 3. Codebase Package Map

### Binaries (`cmd/`)

| Binary | Target OS | Responsibility |
|---|---|---|
| `cmd/fusebox-agent` | Windows, Linux, macOS | Host PC daemon (`serve`) and DuckDB JSONL audit exporter (`audit-export`). |
| `cmd/fusebox-sandbox` | Linux | End-to-end cloud session orchestrator: connects tunnel, mounts FUSE outside sandbox, populates `proxy-bash` shims, syncs `~/.claude` whitelist, launches sandbox driver, binds port forwards, and runs target command. |
| `cmd/fusebox-fused` | Linux | Standalone guest FUSE `/workspace` daemon + Unix control socket server + `/proc` overlay generator. |
| `cmd/proxy-bash` | Linux | Drop-in `bash`/`sh` and `PATH` toolchain/system-command shim communicating with `fusebox-fused` over `FUSEBOX_CONTROL_SOCK`. |
| `cmd/fusebox-guest-agent` | Linux (microVM) | In-guest `AF_VSOCK` port `5000` execution daemon inside Firecracker microVMs. |
| `cmd/fusebox-bench` | Linux, macOS, Windows | Latency benchmark comparing naive per-file RPCs vs `batch_stat` + negative cache, single-RTT `open_read`, and push-down execution at `0ms`, `100ms`, and `200ms` simulated RTT. |

### Internal Packages (`internal/`)

| Package | Key Types & Files | Core Responsibilities |
|---|---|---|
| `internal/protocol` | `Envelope`, `RPCError`, `FileAttr`, `ExecStartRequest` | Wire types, JSON-RPC 2.0 method constants, and bidirectional POSIX `errno` translation (`ENOENT`, `EEXIST`, `EACCES`, `EBUSY`, `EFBIG`, `ESTALE`, `ENOTCONN`, `ECANCELED`). |
| `internal/transport` | `ConnMux`, `PortForwarder` | Full-duplex WebSocket multiplexer (`gorilla/websocket`), concurrent request correlation, `rpc.cancel` propagation, simulated RTT injection, reconnect state machine, and `net.*` TCP stream relay. |
| `internal/pathmap` | `Mapper`, `ReplaceHostRootWithWorkspace` | Bidirectional `/workspace` <-> host root resolution, symlink escape containment, Windows reserved device names (`CON`, `NUL`, `COM1`..`LPT9`), illegal character/trailing dot-space validation, case-insensitive collision checks, and literal `HostRoot` string sanitization (POSIX, Windows drive, `\\?\`, UNC, forward-slash, escaped-backslash, and MSYS `/c/...` forms). |
| `internal/cache` | `LayeredCache` | Monotonic-clock TTL caches for positive `FileAttr`, directory listings, negative `ENOENT` lookups, and small immutable file slices, with targeted path/subtree/full invalidation. |
| `internal/fusefs` | `Controller`, `FuseRoot` | `go-fuse/v2` VFS node implementation (`fs.NodeSymlinker` + `fs.NodeLinker`), single-RTT `fs.open_read` / `fs.read_all` / `fs.write_all` fast paths, chunked buffered write-back (`writeBufHandle`), 1 MiB unwindowed large-file slurp guard (`EFBIG`), optimistic `expected_mtime_ns` conflict detection (`ESTALE`), two-step case-only renames, and local Unix control socket server (`snapshot`, `kill_vpid`, `invalidate_prefix`, `set_venue_config`) for `proxy-bash`. |
| `internal/bashproxy` | `Runner`, `ClassifyVenue`, `DefaultShimNames` | Parses shell invocations (`-c`, `-ec`, `-euc`, `-o pipefail -c`, scripts, interactive fallback), applies execution-venue classification (`setup` vs `task`, container-only tools/prefixes vs host-local vs mixed `/tmp` file utilities, direct `argv` `shell="none"`), fails closed without `FUSEBOX_CONTROL_SOCK`, routes host commands via `exec.*`, translates virtual PIDs, and virtualizes `uname`, `ps`, `kill`, `df`, `free`, `nproc`, `hostname`, `whoami`, `id`, and `date`. |
| `internal/pidmap` | `Table` | Session-scoped bidirectional allocator mapping guest Virtual PIDs (`vPID >= 2000`) to host OS PIDs (`host_pid`) and `exec_id`s. |
| `internal/vproc` | `MaterializeOverlay` | Renders Linux-compatible `/proc/cpuinfo`, `/proc/meminfo`, `/proc/uptime`, and `/proc/loadavg` from the Host PC's `HostMetrics`. |
| `internal/sandbox` | `NamespaceDriver`, `OCIDriver`, `FirecrackerDriver`, `ManagedSession`, `ResolveHostAgentBinds` | Pluggable sandbox isolation backends, BPF/OCI seccomp filters, default read-only host-installed agent binary/runtime binding under `/opt/fusebox/agents` (with `noexec`/userns permission checks and `$HOME`/`~/.claude` guards), `~/.claude` portable whitelist sync (stripping Windows-only `CLAUDE_CODE_USE_POWERSHELL_TOOL`) with conflict detection, and in-netns TCP port-forward listener creation. |
| `internal/agent` | `Agent`, `fs_handlers.go`, `exec_handlers.go`, `watcher.go` | Cross-platform Host PC RPC server, staging temp-file atomic writes, OS process-tree lifecycle (`-pgid` on POSIX, `CREATE_NEW_PROCESS_GROUP` + `taskkill /T /F` on Windows), `fsnotify` watcher, idempotency cache, and `net.*` local port dialer. |
| `internal/policy` | `Engine`, `Config`, `CommandTemplate` | Three-layer security policy evaluation, host-path normalization, clustered/attached `DeniedFlags` inspection (`node -p`, `python3 -uc`), leading `env`/`KEY=VAL` unwrapping, hardware flash `RequireApproval` gate, and fail-closed JSON-stdin plugin hooks. |
| `internal/audit` | `Logger`, `ScrubSecrets` | Pure-Go WAL-mode SQLite logger (`modernc.org/sqlite`), credential/token redaction across commands, paths, and errors, plus JSONL export and starter DuckDB analytics SQL. |

---

## 4. Core Subsystem Designs

### 4.1 High-RTT FUSE Optimization & Consistency Model

Naive FUSE over a 100–200 ms WAN relay suffers catastrophic latency during directory walks and config probing (`node_modules`, `.eslintrc`, `.git`). `fuse-box` eliminates metadata storms through four mechanisms:

1. **Process-Granularity Push-Down First**: `git`, `rg`, `find`, compilers, linters, and Python/Node scripts execute directly on the Host PC via `proxy-bash`, reducing thousands of VFS round-trips to a single `exec.start` stream.
2. **Single-RTT Small File Operations**:
   - Files `<= 64 KiB` use `fs.open_read` (`AutoClose: true`) or `fs.read_all` to open, stat, read, and close in **1 RTT**.
   - Whole-file overwrites `<= 256 KiB` use `fs.write_all`, staging to `.fusebox.tmp.<uuid>` in the target directory on the host, calling `fsync`, verifying `expected_mtime_ns` (returning `ESTALE` if an external editor modified the file concurrently), and performing an atomic `os.Rename`.
3. **Batch Stat & Negative Caching**:
   - `fs.batch_stat` resolves batches of candidate paths in a single RTT and populates both positive attribute entries and **negative (`ENOENT`) cache entries** so repeated missing-config probes complete in `0 RTT`.
   - Cache coherence is maintained by four invalidation triggers:
     1. Local guest FUSE mutations (`write`, `unlink`, `rename`, `mkdir`, `rmdir`).
     2. Post-`exec.exit` subtree invalidation on the command's `cwd`.
     3. Asynchronous `fs.watch_event` notifications pushed from the host's `fsnotify` watcher.
     4. Full cache flush (`InvalidateAll()`) on tunnel reconnect; while disconnected past grace period, VFS calls fail closed with `ENOTCONN` rather than serving stale data.
4. **1 MiB Unwindowed Slurp Guard**:
   - Sequential unwindowed reads on files `> 1 MiB` return `EFBIG` immediately so an agent does not accidentally pull multi-gigabyte build artifacts or waveform dumps over FUSE instead of inspecting them with a push-down script.

### 4.2 Windows NTFS <-> Linux Guest Semantic Bridge

When `fusebox-agent` runs on Windows (or with `--windows-semantics` enabled in tests):
- **Reserved Device Names**: Blocks `CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9` (even with extensions such as `NUL.txt`) with `EINVAL`.
- **Illegal Characters & Trailing Dots/Spaces**: Rejects `<>:"|?*`, control bytes, and trailing `.` or space characters with `EINVAL`.
- **Case-Collision Detection & Two-Step Rename**: Detects sibling case collisions (`Foo.cs` vs `foo.cs` -> `EEXIST`) and executes case-only renames (`a.cs` -> `A.cs`) via an intermediate `.fusebox.case.<uuid>` hop so NTFS updates directory casing reliably.
- **Lock Translation**: Maps Windows mandatory file-sharing violations (`ERROR_SHARING_VIOLATION`, `ERROR_LOCK_VIOLATION`) to `EBUSY` (`retryable: true`).
- **Permission Synthesis**: On Windows hosts (or `--windows-semantics`), synthesizes executable bits (`0755`) on `.sh`, `.py`, `.exe`, `.bat`, `.cmd`, `.ps1` scripts. On native POSIX hosts without `--windows-semantics`, preserves the host file's real POSIX permission bits so editing non-executable `.py`/`.sh` files does not flip `0644` to `0755`.

### 4.3 Push-Down `proxy-bash` & System Virtualization

`bashproxy.PopulateShimDir` installs `proxy-bash` at the head of sandbox `PATH` alongside symlinks matching `DefaultShimNames` (`bash`, `sh`, `git`, `rg`, `find`, `dotnet`, `cargo`, `rustc`, `go`, `npm`, `pnpm`, `yarn`, `bun`, `node`, `npx`, `python`, `python3`, `pip`, `pip3`, `pytest`, `prettier`, `eslint`, `clang-format`, `openocd`, `xsdb`, `vivado`, `dfu-util`, `pyocd`, `esptool`, `esptool.py`, `pwsh`, `powershell`, plus `uname`, `ps`, `kill`, `df`, `free`, `nproc`, `hostname`, `whoami`, `id`, `date`, `top`, `htop`). See `docs/exec-venue-policy.md` for container vs push-down venue routing, session-isolated `HOME`/`USERPROFILE` assembly, and `PIP_REQUIRE_VIRTUALENV=1` enforcement.

- **Shell Flag Parsing**: `parseShellArgs` handles standard and combined shell flags (`bash -c "..."`, `bash -ec "..."`, `bash -euc "..."`, `bash -o pipefail -c "..."`), preserving `set` options (`-e`, `-u`, `-x`, `-o pipefail`) when forwarding compound commands to the host shell.
- **Virtual PIDs & Process Isolation**: `ps` queries `exec.list` (which returns **only** processes spawned by the current `session_id`), allocates/looks up session `vPID`s (`>= 2000`), and renders standard Linux `ps aux` rows. `kill -TERM <vpid>` translates `<vpid>` back to `exec_id` and terminates the entire host process tree (`exec.signal` with `tree: true`).
- **Reconnect & Idempotent Reattachment**: Each `exec.start` carries a deterministic `idempotency_key`. On transient socket loss, `proxy-bash` retries (`0s`, `1s`, `3s`) and reattaches to an already-running or recently-completed host execution without re-running non-idempotent commands.

### 4.4 Sandbox Drivers & Defense-in-Depth Hardening

All three drivers implement `sandbox.Driver` (`internal/sandbox/driver.go`). For a detailed driver trade-off matrix (`kiri` / `docker` / `podman` / `namespace` / `firecracker`) and a command-by-command execution comparison against `cc-desk-tunnel`, see [`docs/comparison.md`](comparison.md).

1. **`namespace` Driver (`internal/sandbox/namespace_linux.go` — primarily for automated testing / CI / containerless fallback)**:
   - Intended for fast zero-image CI and local automated isolation testing rather than daily production runs (use `kiri`, `docker`, `podman`, or `firecracker` for real agent workloads).
   - Spawns a persistent per-session namespace holder daemon (`CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWCGROUP`) that brings loopback `lo` up (`SIOCSIFFLAGS`) inside an isolated network namespace with **zero external interfaces** (host `127.0.0.1` ports and internet egress fail with `ECONNREFUSED` / `ENETUNREACH`).
   - Supports `SandboxNetListener.ListenTCP`: binds forwarded ports (`--forward`) **inside** the sandbox's `netns` and passes the listening `net.Listener` file descriptor back to the outside orchestrator over `SCM_RIGHTS` so forwarded ports are reachable inside the sandbox without exposing them on the cloud host.
   - Each `Exec` enters the session `userns` + `netns` and creates fresh `CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWCGROUP` namespaces, pivots root (`pivot_root`) onto a read-only system view with per-session writable `/tmp` and `/home/sandbox`, bind-mounts `/workspace`, synthetic `/proc` files (`cpuinfo`, `meminfo`, `uptime`, `loadavg`), optional `--bind` (`ExtraBinds`, read-only when `:ro`) toolchains, and a read-only control-socket directory, sets `PR_SET_NO_NEW_PRIVS`, and installs a BPF `seccomp` filter blocking:
     - Legacy and Linux 5.2+ mount syscalls (`mount`, `umount2`, `pivot_root`, `open_tree`, `move_mount`, `fsopen`, `fspick`, `fsmount`, `fsconfig`, `mount_setattr`)
     - Kernel/process escape syscalls (`ptrace`, `kexec_load`, `kexec_file_load`, `init_module`, `finit_module`, `delete_module`, `bpf`, `perf_event_open`, `userfaultfd`, `keyctl`, `unshare`, `setns`)
     - `io_uring_setup`, `io_uring_enter`, `io_uring_register`
     - `socket(AF_VSOCK, ...)` (`EAFNOSUPPORT`)
2. **`oci` Driver (`internal/sandbox/oci.go` — Kiri, Docker, Podman)**:
   - Explicit `--driver kiri` / `docker` / `podman` locates `kiri` (`KIRI_SOCKET` / `~/.kiri/run/docker.sock`), Docker, or Podman. `--driver auto` selects `namespace` on Linux even when those OCI runtimes are installed.
   - Enforces `--cap-drop ALL`, `--security-opt no-new-privileges`, custom OCI seccomp JSON profile (matching the BPF denylist), `--network none` by default, `--userns` (`keep-id` on Podman, `host` on Kiri, omitted on Docker unless explicitly configured), `--user <uid>:<gid>`, `--read-only` root filesystem with `noexec,nosuid` `/tmp` tmpfs, `--pids-limit`, `--memory`, `--cpus`, and a `:ro` bind mount on `/opt/fusebox/run`.
3. **`firecracker` Driver (`internal/sandbox/firecracker.go`, `vsock_linux.go`)**:
   - Launches microVMs exclusively through `jailer` by default (`BuildFirecrackerLaunch` + `prepareFirecrackerJail`), staging `vmlinux`, **read-only** `rootfs.ext4` (`/dev/vda`), and a per-session ephemeral **writable** `scratch.ext4` (`/dev/vdb`) inside the chroot jail.
   - Inside the guest (`scripts/build-firecracker-rootfs.sh`), `/sbin/fusebox-guest-init` mounts `/dev/vdb` over `/tmp`, `/home`, `/workspace`, `/opt/fusebox/run`, and `/opt/fusebox/vproc`, then starts `/usr/bin/fusebox-guest-agent` (`AF_VSOCK` port `5000`) and `/usr/bin/fusebox-fused`.
   - Host `firecrackerInstance.Exec` dials the jailed `fc.vsock` UDS (`CONNECT 5000\n`), streams `stdin` chunks (`fcVsockFrame`), and captures `stdout`, `stderr`, and `exit_code`.

### 4.5 Three-Layer Security Policy, HostRoot Normalization & Audit Log

1. **Literal `HostRoot` Normalization (`pathmap.ReplaceHostRootWithWorkspace`, `policy.Engine.NormalizeHostPaths`)**:
   - Before policy evaluation, plugin hooks, or SQLite audit persistence, any literal occurrence of the host workspace root (e.g. `/srv/project`, `D:\Projects\Repo`, `D:/Projects/Repo`, `D:\\Projects\\Repo`, `\\?\D:\Projects\Repo`, or `/d/Projects/Repo`) in `Path`, `Cwd`, `Command` (`RawCommand`), `Argv`, or `Error` is rewritten to `/workspace` respecting path boundaries (so sibling directories like `/srv/project-other` are untouched).
   - At OS process spawn time (`translateGuestWorkspaceRefs`), `/workspace` references are mapped back to the real `HostRoot` on the host OS.
2. **Policy Layers (`internal/policy`)**:
   - **Layer 1 (`PathRules`, `AllowedPorts`, `AllowedSources`)**: Longest-prefix path rule matching (`rw`, `ro`, `deny`) plus optional `RequireDeleteAppr`, TCP port-forward policy (LAN/private sources may use any localhost port when `allowed_ports` is empty; a non-empty list is a whitelist), and source-IP filtering (LAN/RFC1918/link-local/ULA/`100.64.0.0/10` allowed by default; public internet denied unless listed in `allowed_sources`). Token auth remains required.
   - **Layer 2 (`CommandTemplate` & Structural Filter)**: Strips leading `KEY=VAL` assignments and `/usr/bin/env` wrappers, checks `AllowedSubcmds`, blocks inline eval flags (`node -e/--eval/-p/--print`, `python -c`, `python3 -c`, including attached/clustered short flags like `-pe` or `-uc`), enforces `StrictTemplates` shell-metacharacter blocking unless `allow_shell_meta: true`, and gates hardware-programming tools (`openocd`, `dfu-util`, `esptool.py`) behind `RequireApproval`.
   - **Layer 3 (`PluginHooks`)**: Timeout-bounded (`default 3000ms`) external executables (`on_read`, `on_write`, `on_exec`) receiving JSON on `stdin` and returning `{"allow": true|false, "reason": "...", "rewrite_command": "..."}`. Non-zero exit codes, invalid JSON, or timeouts **fail closed**.
3. **Audit & Secret Scrubbing (`internal/audit`)**:
   - Logs metadata only (never file contents) to WAL-mode SQLite (`audit_events`).
   - `ScrubSecrets` redacts Bearer headers, `ghp_`/`github_pat_`/`sk-ant-`/`sk-`/`AKIA`/`xoxb-` tokens, URL userinfo passwords, URL query secrets (`?token=...`, `&api_key=...`), and `TOKEN=`/`SECRET=`/`PASSWORD=` assignments across `Path`, `Command`, and `Error`.
