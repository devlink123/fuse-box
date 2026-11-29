# Fuse-Box Session Handoff & Continuation Guide

This document captures the exact state of the repository, merged pull requests, non-negotiable security invariants, verification commands, and recommended next engineering milestones so a new session can pick up seamlessly.

---

## 1. Current Repository Baseline

- **Repository**: `github.com/devlink123/fuse-box` (Go `1.22`, `CGO_ENABLED=0`)
- **Active Track**: **Track A (Go)** and **Track B (Rust `fuser` + `tokio` guest daemon, `rust/`)** are both implemented and verified (`cargo fmt` + `fusebox-protocol` unit tests verified on Windows; full Linux FUSE/Namespace/E2E tests cross-compiled from Windows and verified in WSL2 `Mint` with `/dev/fuse` + root namespaces).
- **2026-11-29 Hardening & Exec-Venue Implementation** (addressing `docs/fuse-box-review-2026-11-28.md` P0–P2, `docs/exec-venue-policy.md`, and documented driver/`cc-desk-tunnel` comparison in `docs/comparison.md`):
  - **Exec Venue Policy (`internal/bashproxy/venue.go`, `rust/crates/proxy-bash/src/venue.rs`, `internal/agent/exec_handlers.go`)**: unified `DefaultShimNames`, setup/task phase routing (`--phase`, `FUSEBOX_PHASE`, `ctrl.sock` `set_venue_config`), AI agent / container-only vs host-local vs mixed `/tmp` file-utility classification (fail-fast `exit 126` with `/workspace/.fusebox-tmp` hint when push-down tools reference container `/tmp`), direct `argv` execution (`shell: "none"`) with shell fallback for leading `VAR=val` / pipelines, per-session isolated host `HOME`/`USERPROFILE`/`APPDATA`/`LOCALAPPDATA`/`TMP`, `PIP_REQUIRE_VIRTUALENV=1` + `pip --user`/`npm -g` package guard, and `--bind` support in `NamespaceDriver` (`internal/sandbox/namespace_linux.go`).
  - **Fail-Closed Policy & Auth Defaults (`cmd/fusebox-agent`, `internal/policy`, `internal/transport`, `internal/audit`)**: `--token`/`FUSEBOX_TOKEN` required by default (`--allow-insecure-no-token` opt-out), LAN/private/overlay tunnel sources allowed by default with public-internet sources denied (`allowed_sources` / `--allow-source` to go beyond LAN), `AllowAllLocalPorts: false` with empty `allowed_ports` meaning any localhost port for an already-allowed LAN peer, `StrictTemplates: false` with `--strict-policy` / `block_inline_eval` opt-in, `proxy-bash` fail-closed without `FUSEBOX_CONTROL_SOCK`, strict `FilterEnv`, bounded WebSocket connections/message sizes (`64` conns / `16 MiB`) and reconnect schedule (`GracePeriod: 60s`), SQLite/policy `ScrubSecrets` parity, and non-blocking 500ms pipe drain so daemonized grandchildren cannot hang `exec.exit`.
  - **FUSE & Sandbox Completeness (`internal/fusefs`, `internal/agent`, `internal/sandbox`, `internal/pathmap`, `rust/crates/fusebox-fused`)**: added `fs.link` (`NodeLinker` + Rust `Filesystem::link` + `handleFSLink`), `--driver auto` default (`docker -> kiri -> podman -> namespace`; Firecracker explicit) with vanilla Docker `--userns` compatibility, default read-only host-installed agent CLI reuse (`--mount-host-agents=true`, `--agent-bind`, narrow `/opt/fusebox/agents/<name>:ro` binds + `/home/sandbox/.local/bin` symlinks + `ST_NOEXEC`/userns permission validation + `$HOME`/live `~/.claude` guards), POSIX native mode preservation in `Mapper.SynthesizeMode` (fixing `.py` `0644`->`0755` flips on edit), automatic stripping of `CLAUDE_CODE_USE_POWERSHELL_TOOL` in `SyncClaudeGlobalDir`, full Rust `fusebox-fused` parity (`symlink`, `link`, `set_mode`, rename-tracked `WriteBuf`, chunked large flush, atomic `FS_CREATE`, `O_TRUNC` seeding, `O_APPEND`), unmount-gated `StateDir` cleanup, bounded `namespaceInstance.Stop(ctx)`, and Firecracker `boot_args`/timeout hardening.
- **Merged PR History on `main`**:
  1. **[PR #1](https://github.com/devlink123/fuse-box/pull/1)** (`b610510` — `cursor/fuse-box-sandbox-proxy-763c`):
     - `57d3d43`: Initial end-to-end Fuse-Box implementation (`protocol`, `transport`, `pathmap`, `cache`, `fusefs`, `pidmap`, `vproc`, `bashproxy`, `sandbox`, `agent`, `policy`, `audit`, 5 `cmd/*` binaries, `scripts/build-firecracker-rootfs.sh`, and `test/integration/e2e_linux_test.go`).
     - `9ef89f5`: Blocked Linux 5.2+ mount API syscalls (`open_tree`, `move_mount`, `fsopen`, `fspick`, `fsmount`, `fsconfig`, `mount_setattr`) in BPF and OCI seccomp profiles.
     - `1de6082`: Addressed all 8 inline security review findings:
       - Persistent per-session `CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWCGROUP` daemon in `NamespaceDriver` with loopback bring-up (`SIOCSIFFLAGS`) and `SCM_RIGHTS` in-netns TCP port-forward listener binding (`SandboxNetListener`).
       - Hardened `OCIDriver` (`--network none`, `--userns`, `--user`, `--read-only`, `noexec,nosuid` `/tmp` tmpfs, `:ro` control socket directory).
       - Hardened `FirecrackerDriver` (jailed launch, read-only `rootfs.ext4` + ephemeral writable `scratch.ext4`, streaming vsock `stdin`/`stdout`/`stderr`).
       - Combined/prefixed `bash -c` flag parsing (`-ec`, `-euc`, `-o pipefail -c`) in `internal/bashproxy/proxy.go`.
       - Attached/clustered `DeniedFlags` matching (`node -p`/`--print`, `-pe`, `python3 -uc`) and leading `env`/`KEY=VAL` unwrapping in `internal/policy/engine.go`.
       - `ScrubSecrets` applied to `audit.Event.Path` + expanded URL query and filename token regexes in `internal/audit/sqlite.go`.
     - `a41e694`: Normalized literal `HostRoot` paths (POSIX and Windows drive, `\\?\`, UNC, forward-slash, escaped-backslash, MSYS `/c/...`, and case-insensitive forms) to `/workspace` across `Command` (`RawCommand`), `Argv`, `Cwd`, `Path`, and `Error` before policy evaluation, plugin hooks, and SQLite audit logging.
  2. **[PR #2](https://github.com/devlink123/fuse-box/pull/2)** (`6bfedf5` — `cursor/firecracker-jailer-exec-c38c`):
     - Added `cmd/fusebox-guest-agent/main.go`, `internal/sandbox/vsock_linux.go` (`unix.AF_VSOCK` / `unix.SockaddrVM` port `5000` listener) + `vsock_stub.go`, `BuildFirecrackerLaunch`, and `internal/sandbox/firecracker_test.go`, unified with PR #1's streaming and single-shot vsock frame support.

- **Completed Milestones (Wave 1 + Wave 2, uncommitted on top of `main`)**:
  1. **GitHub Actions CI** (`.github/workflows/ci.yml`): `linux-go` (gofmt, `go vet`, `bash -n`, `CGO_ENABLED=0` build of `./cmd/...`, Windows amd64/arm64 + darwin arm64 cross-builds, `go test -race` with `/dev/fuse` + userns enabled), `windows-go` (build + tests of protocol/pathmap/policy/audit/transport/agent/`cmd/fusebox-agent`), and `rust-guest` (`setup-go` + `/dev/fuse` so the live Go<->Rust interop test runs and fails the job if it skips). `.gitattributes` forces LF for `*.sh`, `scripts/**`, and workflows.
  2. **Interactive `RequireApproval` channels** (`internal/policy/approval.go`, `cmd/fusebox-agent/approval.go`): `--approval-mode deny|tty|webhook|desktop|command|auto`, `--approval-timeout`, `--approval-webhook-url/-token/-secret` (HMAC `X-Fusebox-Signature`), `--approval-command`; fail-closed, with host-path + secret scrubbing of every prompt.
  3. **Interactive PTY/TUI** (`internal/agent/pty*.go`, `internal/bashproxy/pty_mode.go`): `exec.start` `pty: {rows, cols, term}`, `exec.resize`, `proxy-bash --pty` / `FUSEBOX_FORCE_PTY`, `/dev/ptmx` on Linux/macOS and ConPTY on Windows (documented in [`protocol-v1.md`](protocol-v1.md)).
  4. **Zero-NIC Firecracker on KVM** (`internal/sandbox/firecracker_bridge.go`, `cmd/fusebox-guest-agent`): host `AF_VSOCK` bridges (exec `5000`, control socket `5001`, authenticating tunnel `5002`) and optional `virtiofsd` `/workspace` share (`SessionSpec.VirtiofsdBin` / `WorkspaceHostMount`); `network-interfaces` is always empty. Unit-tested only (no live KVM in CI).
  5. **Windows Job Object** (`internal/agent/proc_windows.go`): `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` guarantees grandchildren die with `fusebox-agent.exe` (`proc_windows_test.go`).
  6. **Track B Rust guest daemon** (`rust/`): crates `fusebox-protocol`, `fusebox-transport`, `fusebox-fused` (`fuser` + `tokio`), `proxy-bash`; `ctrl.sock` interchangeable with Go; live `/dev/fuse` interop suite against the Go `fusebox-agent`. Footprint (x86_64 WSL2, release `opt-level="s"` + fat LTO + strip):

     | | Rust | Go (default) | Go (`-s -w`) |
     | --- | ---: | ---: | ---: |
     | `fusebox-fused` binary | 1.7 MB | 8.1 MB | 5.5 MB |
     | `proxy-bash` binary | 0.6 MB | 5.4 MB | 3.7 MB |
     | `fusebox-fused` RSS idle after mount | 4.7 MB | 6.9 MB | |
     | `fusebox-fused` RSS after 200 cold reads | 4.8 MB | 9.3 MB | |
     | 20 x `proxy-bash -c true` | 109 ms | 142 ms | |

- **Wave 2 integration fixes**:
  - `fs.open` with `append` no longer sets `O_APPEND` (Go's `WriteAt` rejects it with `EIO`); `openHandle.appendMode` + per-handle `mu` emulate append (seek-to-EOF + `Write`) in `fs.write_at` (`TestAgentFSOpenAppendWriteAt`).
  - Go `fusefs` large-file guard is sticky per handle (`tripped`/`tripOff`): retries and continuation at/after the trip offset keep returning `EFBIG` (extended `TestLiveFUSEMountReadWriteCaseRenameAndLargeGuard`).
  - `audit.ScrubSecrets` fully redacts base64 values containing `/`, `+`, `=` (e.g. `AWS_SECRET_ACCESS_KEY=wJalr.../K7MDENG/...`) via `reEnvSecretB64`, anchored on a value delimiter so path-like values and non-secret args are untouched (`TestScrubSecretsBase64SlashValues`).
  - Policy hook tests no longer need `python3`: they re-exec the test binary (`TestHelperPolicyHookProcess`, `GO_WANT_POLICY_HOOK_HELPER=1`), so `internal/policy` passes natively on Windows; `TestMapperWindowsSemanticsAndConfinement` only simulates the dual-case collision on genuinely case-sensitive filesystems.

---

## 2. First Commands to Run in a New Session

Run this single verification sequence at the start of any new session to confirm the workspace is healthy:

```bash
# 1. Verify Linux static builds (all 6 commands) and Windows zero-CGO cross-build
CGO_ENABLED=0 go build ./cmd/... && \
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o /tmp/fusebox-agent.exe ./cmd/fusebox-agent && \
rm -f /tmp/fusebox-agent.exe

# 2. Validate Firecracker rootfs builder script syntax
bash -n scripts/build-firecracker-rootfs.sh

# 3. Run full unit + live /dev/fuse + Linux namespace/seccomp/netns race test suite
#    (on WSL2 run the TestNamespace*/e2e tests as root: `wsl -d Ubuntu -u root`, unprivileged remount fails)
go test -v -race -count=1 ./...
#    zig-cc/WSL2 variant: CGO_ENABLED=1 CC=~/.local/bin/gcc go test -race -ldflags=-linkmode=external -count=1 ./internal/...

# 4. Optional: run 0ms / 100ms / 200ms WAN relay benchmark
go run ./cmd/fusebox-bench --files 40

# 5. gofmt must be empty for LF content (a CRLF working tree on Windows makes raw `gofmt -l` list files;
#    check with: for f in $(git ls-files '*.go'); do git show :$f | gofmt -l; done)
gofmt -l ./cmd ./internal ./test
```

Native Windows (PowerShell; note Windows hosts with `GO111MODULE=off` default must set `$env:GO111MODULE='on'`):

```powershell
$env:GO111MODULE='on'
go test -count=1 ./internal/protocol/... ./internal/pathmap/... ./internal/policy/... ./internal/audit/... ./internal/transport/... ./internal/agent/... ./internal/bashproxy/... ./internal/cache/... ./internal/pidmap/... ./internal/vproc/... ./cmd/...
```

Cross-compile & run Linux FUSE/Namespace/E2E suite inside WSL2 (`wsl -u root`, without needing `go` installed inside WSL2):
```powershell
$env:GO111MODULE='on'; $env:CGO_ENABLED='0'; $env:GOOS='linux'; $env:GOARCH='amd64'
# Build *.test + proxy-bash into a shared temp folder, then execute with -test.v inside `wsl -u root`
# (see test/integration/e2e_linux_test.go; supports FUSEBOX_TEST_PROXY_BASH for prebuilt proxy-bash).
```

Track B (Rust, `rust/`; needs `go`, `/dev/fuse`, `fusermount3` for the live interop test, which prints `SKIP` and passes otherwise):

```bash
CARGO_TARGET_DIR=/tmp/fusebox-rust-target cargo fmt --manifest-path rust/Cargo.toml --all -- --check
CARGO_TARGET_DIR=/tmp/fusebox-rust-target cargo test --manifest-path rust/Cargo.toml --workspace
# Live Go<->Rust interop only (must not print "SKIP interop"):
cargo test --manifest-path rust/Cargo.toml -p fusebox-fused --test interop_go_agent -- --nocapture --test-threads=1
```

---

## 3. Critical Security Invariants (Do Not Regress)

When modifying `internal/sandbox`, `internal/policy`, `internal/audit`, `internal/pathmap`, or `internal/agent`, preserve these invariants (all covered by existing tests):

1. **`fusebox-fused` Stays Outside the Sandbox**: Never run the WebSocket tunnel client or hold `FUSEBOX_TOKEN` inside the untrusted guest namespace/container/microVM. Only `/workspace` (FUSE mount) and `/opt/fusebox/run` (read-only directory holding `ctrl.sock`) are exposed inside the sandbox.
2. **Linux UNIX_PATH_MAX Limit (`108` bytes)**: `StartManagedSession` (`internal/sandbox/orchestrator.go`) falls back to `/tmp/fbx-<id>/ctrl.sock` when `stateDir` paths exceed 90 bytes. Keep socket paths short so `net.Listen("unix", ...)` never fails under deep temp directories.
3. **Seccomp Must Block Both Legacy & New Linux Mount APIs**: Both `internal/sandbox/seccomp_linux.go` and `WriteOCISeccompProfile` must deny `mount`, `umount2`, `pivot_root`, `open_tree`, `move_mount`, `fsopen`, `fspick`, `fsmount`, `fsconfig`, `mount_setattr`, `io_uring_*`, and `socket(AF_VSOCK, ...)` (`TestNamespaceSeccompBlocksNewMountAPI`).
4. **Network Isolation + In-Netns Port Forwarding**: `NamespaceDriver` must keep `CLONE_NEWNET` isolated (only `lo` up) and bind forwarded ports via `SandboxNetListener.ListenTCP` (`SCM_RIGHTS`) inside the guest `netns`, never on the cloud host's network stack (`TestNamespaceSandboxIsolationVProcAndSeccomp`).
5. **Zero Host-Path or Secret Leakage in Policy Hooks & SQLite Audit**:
   - `Mapper.SanitizeHostPaths` and `policy.Engine.NormalizeHostPaths` must run **before** `CheckExec`/`PluginHooks` and **before** `recordAudit` (`TestPolicyHostRootNormalizationPOSIXAndWindowsInRawCommand`, `TestAgentAuditNormalizesLiteralHostRootInCommandColumn`).
   - `audit.ScrubSecrets` must sanitize `Path`, `Command`, and `Error`, including base64 secrets that contain `/`, `+`, `=` (`TestSQLiteAuditSecretScrubbingAndDuckDBExport`, `TestScrubSecretsBase64SlashValues`).
6. **`CGO_ENABLED=0` Portability**: Keep `modernc.org/sqlite` and Linux/non-Linux build tags (`//go:build linux` vs `//go:build !linux`) clean so `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/fusebox-agent` always succeeds.

---

## 4. Milestone Status & Recommended Next Steps

All baseline milestones + 2026-11-29 review P0–P2 hardening, Exec Venue implementation, default host-installed agent reuse (`--mount-host-agents`), POSIX mode fix, and Rust `fusebox-fused` parity are **done** and verified across Windows (`TestLiveAgentServeExecLinkAndAudit`, etc.), Rust `fusebox-protocol` (25/25), WSL2 Linux FUSE/Namespace E2E (`TestEndToEndCloudCodeWorkflowInsideIsolatedSandbox`, `TestResolveHostAgentBindsNarrowVersionDirsAndNodeCompanion`, `TestSynthesizeModePOSIXPreservesNonExecPythonFile`, `TestLiveFUSEHardlinkRenameBufferedWriteOExclAndLargeChunk`), and zero-flag live Claude Code (`glm-5.4[1M]`) inside `fusebox-sandbox --driver namespace` (219 SQLite audit events verified with zero host-root or token leaks and preserved `0644` mode on `calc.py`). Remaining environment-gated follow-ups:

1. **Live VPS Kiri validation — DONE (`feat/reverse-connect`)**: Verified on Ubuntu 26.04 LTS (`x86_64`) with `kiri-lite` v0.2.2, `user_allow_other`, default `--mount-host-agents=true` reusing host-installed Claude Code `2.1.332`, `--claude-dir`, and live Windows 11 `fusebox-agent.exe connect` <-> VPS `fusebox-sandbox --driver kiri --listen` (Claude `glm-5.4[1m]` read/fixed Windows `calc.py` over FUSE and verified `python calc.py` via push-down in ~9s; 35 SQLite audit events with zero host-root or token leaks). Operational pitfalls (`docker0` shadowing `kiri0` `172.17.0.0/16`, non-root `kiri host-access <user>` for Claude permissions, cloud firewall/Mihomo fake-IP `EOF`, `settings.json` `ANTHROPIC_BASE_URL` precedence, Windows CRLF `\r` rejection) are documented in [`docs/user-guide.md`](user-guide.md).
2. **Live KVM Firecracker validation**: run `fusebox-sandbox --driver firecracker` plus `fusebox-guest-agent` on a host with `/dev/kvm` and kernel/rootfs images.
3. **Cross-OS WSL2 NAT networking — RESOLVED via Reverse-Connect (`feat/reverse-connect`)**: `fusebox-agent.exe connect` dials WSL2 `fusebox-sandbox --listen` outbound over pinned `wss://` or LAN `ws://` without touching Windows Firewall.
4. **Rust Linux guest build & interop test**: compile and run `cargo test --manifest-path rust/Cargo.toml --workspace` / `interop_go_agent` on a Linux host with `cargo` + `/dev/fuse`.
5. **Line endings**: the Windows working tree is CRLF (`core.autocrlf=true`) while the index is LF, so raw `gofmt -l` lists CRLF files locally. CI on Linux is unaffected; `.gitattributes` pins LF only for shell scripts and workflows.

---

## 5. Planned Next-Session Enhancements & AI Agent Workaround Roadmap

The following candidate enhancements address remaining cross-network, container-driver, and AI-agent ergonomics limitations (see also [`docs/comparison.md`](comparison.md)):

### 5.1 Optional Reverse-Connect Transport (`fusebox-agent connect`, inspired by `cc-desk-tunnel`)
- **Direct Reverse Mode — DONE (`feat/reverse-connect`)**: `fusebox-sandbox --listen <addr>` (default persistent self-signed ECDSA TLS in `~/.config/fusebox/listen-{cert,key}.pem`, `/v1/reverse`, passive `ConnAcceptor` in `transport.Client` with takeover, 60s grace period, and post-expiry recovery) + `fusebox-agent connect` (pinned `--server-fingerprint`, LAN/internal-DNS plaintext relaxation with warning, `--require-tls` / `--allow-insecure-ws`, infinite `0->1->3->6->15->30s` reconnect). Verified on Windows <-> WSL2 and Windows <-> Ubuntu 26.04 VPS Kiri.
- **Multi-Device / Multi-Session Reverse Relay** (optional next step): single public TLS port on VPS accepting persistent outbound connections keyed by `device_id`/`workspace_id`, with offline reconnect grace hold on PC sleep/wake so active cloud agent sessions survive brief disconnects.

### 5.2 Driver, Cross-OS & Runtime Limitations to Address
1. **OCI (`kiri`/`docker`/`podman`) `--forward` & Built-in Allowlisted AI API Proxy under `--oci-network none`**:
   - Production/daily usage targets `kiri`, `docker`, and `podman` (`namespace` is primarily for automated testing/CI with fixed `CLONE_NEWNET` no-egress isolation). Currently only `NamespaceDriver` implements `SandboxNetListener` (`SCM_RIGHTS` FD injection into `CLONE_NEWNET`).
   - *Design*: reuse the already-mounted `/opt/fusebox/run` Unix socket directory to expose an allowlisted TCP/HTTP-proxy forwarder (paired with a tiny read-only in-container helper in `/opt/fusebox/shims`), plus an optional built-in sandbox-external AI API allowlist proxy (which can inject API keys outside the sandbox), enabling `--forward` and AI API access inside `--oci-network none` Kiri/Docker containers without extra Linux capabilities or unrestricted internet egress.
2. **Cross-OS Shell & Virtualenv Friction (Linux Sandbox -> Windows `fusebox-agent.exe`)**:
   - Auto-translate common `source .venv/bin/activate && <cmd>` / `. .venv/bin/activate && <cmd>` patterns into `VIRTUAL_ENV=/workspace/.venv` + host `.venv\Scripts` (Windows) / `.venv/bin` (POSIX) `PATH` prepend so direct `shell="none"` execution works even without Git Bash.
   - Stage a secret-free, read-only `/opt/fusebox/run/session-info.json` (exposing `host_os`, `supported_shells`, `large_file_guard_bytes`, `allowed_ports`, `phase`) so shims and prompt generators adapt automatically.
3. **Background Process Observability**:
   - Keep a small bounded output ring buffer (e.g. 64 KiB) per `managedProc` on `fusebox-agent`, expose `exec.logs` (or extend `exec.status`), and provide a lightweight `fusebox-logs <vpid>` shim for inspecting background dev servers (`npm run dev &`).
4. **Large File (`EFBIG`) Ergonomics**:
   - Allow configurable per-extension `large_file_guard_bytes` (e.g., higher cap for image attachments `.png`/`.jpg` while keeping 1 MiB for giant logs/binaries).
5. **`NamespaceDriver` Resource Quotas & Rootless Preflight**:
   - Apply cgroupv2 limits (`memory.max`, `cpu.max`, `pids.max`) when delegated cgroupv2 write access is available, and add a clear preflight check for rootless WSL2 remount limitations.

### 5.3 Dynamic AI Agent System Prompt & Workaround Guide (`/opt/fusebox/AGENT_GUIDE.md`)
Generate a compact, capability-aware guide at session start (staged `:ro` at `/opt/fusebox/AGENT_GUIDE.md`, with an opt-in `--inject-agent-guide` / `--print-agent-prompt` hook for `/home/sandbox/.claude/CLAUDE.md` or `--append-system-prompt`):
- **Workspace mental model**: `/workspace` is the user's real PC repo via FUSE; native `Read`/`Edit`/`Write`/`Glob`/`Grep`/`Bash` work directly (never attempt `ssh` to reach the workspace).
- **Error-to-workaround cheat sheet**:
  - `EFBIG` (>1 MiB): do not slurp over FUSE; use pushed-down `rg`, `head`/`tail`, or a short `python3` slice script.
  - `ESTALE`: file changed on the user's PC since last read; re-read before re-editing.
  - `exit 126` (`mixes /workspace with /tmp`): move temp/patch files into `/workspace/.fusebox-tmp` or transfer via `cp`/`cat`.
  - `PIP_REQUIRE_VIRTUALENV=1` or blocked `pip --user` / `npm -g`: install into project `.venv` / local `node_modules` (or use `--phase setup` for container-side tools).
  - `EACCES` on hardware tools (`openocd`, `esptool.py`, `dfu-util`): requires operator approval; ask the user instead of retrying in a loop.
  - Windows host (`host_os == "windows"`): avoid `/proc/*` and POSIX FIFOs in pushed-down commands, prefer direct tool calls (`python3 -m pytest`, `git ...`) over bash-only syntax when Git Bash is unavailable, and use `pwsh` for Windows-native inspection.
- **Process scope**: `ps` and `kill <vpid>` operate strictly on processes started by the current session.

### 5.4 Suggested Skills for Next Session
- `grilling` (align reverse-connect & OCI Unix-socket forwarding design decisions before coding)
- `codebase-design` (symmetric reverse transport & OCI forwarder module seams)
- `writing-for-agents` (keep `AGENT_GUIDE.md` concise and high-signal)
- `prototype` (validate Unix-socket forwarding in `--network none` or Windows <-> WSL2 reverse-connect)
- `code-review` (review feature branch before opening the next PR)
