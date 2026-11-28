# Fuse-Box Session Handoff & Continuation Guide

This document captures the exact state of the repository, merged pull requests, non-negotiable security invariants, verification commands, and recommended next engineering milestones so a new session can pick up seamlessly.

---

## 1. Current Repository Baseline

- **Repository**: `github.com/devlink123/fuse-box` (Go `1.22`, `CGO_ENABLED=0`)
- **Active Track**: **Track A (Go)** and **Track B (Rust `fuser` + `tokio` guest daemon, `rust/`)** are both implemented, live-interop-tested, and verified on Linux (`/dev/fuse`, namespaces/seccomp, `-race`), native Windows, and Rust (`cargo fmt` + `cargo test --workspace`). Milestones 1-6 below are complete in the working tree (Wave 1 + Wave 2 integration) and pending commit/PR from `main` (`facd781`).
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

Native Windows (PowerShell; no `python3`, `bash`, or `/dev/fuse` needed):

```powershell
go test -v -count=1 ./internal/protocol/... ./internal/pathmap/... ./internal/policy/... ./internal/audit/... ./internal/transport/... ./internal/agent/... ./cmd/fusebox-agent/...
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

All six milestones from the previous handoff are **done** (see Section 1): CI workflow, interactive `RequireApproval` channels, PTY/TUI `exec.*`, zero-NIC Firecracker `vsock` + `virtiofsd` bridges, Windows Job Object, and the Track B Rust guest daemon. Remaining follow-ups:

1. **Commit and open the PR**: the milestone work is still uncommitted on top of `facd781`. Commit `.gitattributes`, `.github/`, `rust/`, `docs/`, and the Go changes together, then confirm the three CI jobs (`linux-go`, `windows-go`, `rust-guest`) are green on GitHub-hosted runners.
2. **Live KVM validation**: the Firecracker `vsock`/`virtiofsd` bridges are unit-tested only. Run `fusebox-sandbox --driver firecracker` plus `fusebox-guest-agent --bridge-control --tunnel-listen ...` on a bare-metal or nested-virtualization host, and add a `fusebox-sandbox` CLI flag for the `virtiofsd` share (currently `SessionSpec` fields only).
3. **Windows PTY and approval coverage on CI**: `TestExecPTYLinux*` are Linux-only by design (skipped on Windows). Consider an interactive `gdb`/`node inspect` smoke test over ConPTY, and a desktop-notification approver integration test on macOS/Windows runners.
4. **Rust parity polish**: forward `append` opens as `fs.open` + `fs.write_at` (the Go agent now supports it), add `wss://` (`--features fusebox-fused/tls`) to the CI matrix, and publish the release binaries alongside the Go ones.
5. **Line endings**: the Windows working tree is CRLF (`core.autocrlf=true`) while the index is LF, so raw `gofmt -l` lists CRLF files locally. CI on Linux is unaffected; `.gitattributes` pins LF only for shell scripts and workflows.
