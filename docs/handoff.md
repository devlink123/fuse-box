# Fuse-Box Session Handoff & Continuation Guide

This document captures the exact state of the repository, merged pull requests, non-negotiable security invariants, verification commands, and recommended next engineering milestones so a new session can pick up seamlessly.

---

## 1. Current Repository Baseline

- **Repository**: `github.com/devlink123/fuse-box` (Go `1.22`, `CGO_ENABLED=0`)
- **Active Track**: **Track A (Go)** is feature-complete, security-reviewed, race-tested, and merged to `main`. **Track B (Rust `fuser` + `tokio` drop-in)** is unstarted and ready to build against [`docs/protocol-v1.md`](protocol-v1.md).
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
go test -v -race -count=1 ./...

# 4. Optional: run 0ms / 100ms / 200ms WAN relay benchmark
go run ./cmd/fusebox-bench --files 40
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
   - `audit.ScrubSecrets` must sanitize `Path`, `Command`, and `Error` (`TestSQLiteAuditSecretScrubbingAndDuckDBExport`).
6. **`CGO_ENABLED=0` Portability**: Keep `modernc.org/sqlite` and Linux/non-Linux build tags (`//go:build linux` vs `//go:build !linux`) clean so `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/fusebox-agent` always succeeds.

---

## 4. Recommended Next Milestones for Continuation

1. **GitHub Actions CI Pipeline (`.github/workflows/ci.yml`)**:
   - Run `gofmt` check, `go vet ./...`, `bash -n scripts/build-firecracker-rootfs.sh`, Linux `CGO_ENABLED=0` build of `./cmd/...`, Windows `amd64`/`arm64` + macOS `arm64` cross-builds of `fusebox-agent`, and `go test -v -race -count=1 ./...` on Ubuntu runners (enabling `/dev/fuse` and unprivileged userns).
2. **Interactive Approval Channel for `RequireApproval` (`internal/policy`, `cmd/fusebox-agent`)**:
   - Wire `policy.ApprovalFunc` in `cmd/fusebox-agent/main.go` to an interactive terminal prompt, desktop notification, or local HTTP/Webhook approval endpoint so hardware flashing (`openocd`, `dfu-util`, `esptool.py`) and `require_delete_approval` can prompt the user in real time.
3. **Interactive PTY / TUI Execution Mode (`exec.*` + `proxy-bash`)**:
   - Extend `exec.start` in [`docs/protocol-v1.md`](protocol-v1.md) with optional `pty: { rows, cols }` + `exec.resize` notification so interactive debuggers (`gdb`, `lldb`, `node inspect`) work seamlessly when invoked manually.
4. **Firecracker End-to-End Tunnel Bridge on KVM Hosts (`internal/sandbox/firecracker.go`)**:
   - Add host-side `vsock` reverse proxy bridging the guest's `fusebox-fused` WebSocket connection (or host-mounted `virtiofsd` `/workspace` share + `vsock`-proxied `FUSEBOX_CONTROL_SOCK`) so Firecracker microVMs need zero guest network interfaces on bare-metal KVM hosts.
5. **Windows Native Job Object Wrapper (`internal/agent/proc_windows.go`)**:
   - Complement `CREATE_NEW_PROCESS_GROUP` + `taskkill /T /F` with a Windows Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so grandchild processes that break out of console groups are guaranteed to terminate even if `fusebox-agent.exe` crashes abruptly.
6. **Track B — Rust Guest Daemon (`fuser` + `tokio`)**:
   - Implement a drop-in Rust `fusebox-fused` + `proxy-bash` crate speaking [`docs/protocol-v1.md`](protocol-v1.md) and validate interoperability against the Go `fusebox-agent` integration test suite for ultra-low memory footprint inside high-density cloud sandboxes.
