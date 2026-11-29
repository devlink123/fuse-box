# fuse-box Code Review — 2026-11-28

> **Resolution Update (2026-11-29)**: All P0 (#1–#4), P1 (#5–#16), and P2 (#17–#30) findings below have been addressed across Go (`internal/*`, `cmd/*`) and Rust (`rust/crates/*`) packages, alongside the 2026-11-29 Exec Venue Policy hardening (`docs/exec-venue-policy.md`):
> - **P0 resolved**: `fusebox-agent serve` fails closed without `--token`/`FUSEBOX_TOKEN` (`--allow-insecure-no-token` opt-out); `AllowAllLocalPorts: false` by default (`--allow-all-local-ports` opt-out); `StrictTemplates: false` with safe defaults + `--strict-policy` / `block_inline_eval` strict toggle; `proxy-bash` (Go & Rust) fails closed without `FUSEBOX_CONTROL_SOCK`; `FilterEnv` denies all on empty `AllowedEnvVars` and blocks `LD_*`/`DYLD_*`/`FUSEBOX_*`/`CLAUDE_*`/`ANTHROPIC_*`; empty `Policy.HostRoot` denies all workspace writes/exec; Firecracker `boot_args` sanitized.
> - **P1 resolved**: `fusefs` chunked `writeBufHandle` (> `MaxChunkBytes`), `Open(O_TRUNC)` mtime seeding, atomic `MethodFSCreate`, rename-tracked buffered writes, `Setattr` sync, `fs.link` (`NodeLinker` + Rust `Filesystem::link`), `DirTTL` RTT scaling, `MaxMessageBytes` (16 MiB) + `MaxConnections` (64), `GracePeriod` (60s) + bounded reconnect schedule, session-isolated host `HOME`/`USERPROFILE`/`TMP` + package-install guard (`PIP_REQUIRE_VIRTUALENV=1`), parsed `isIrreversibleHardwareCmd`, recursive wrapper stripping (`env`, `bash -c`, `sudo`, etc.) + segment checks, `ScrubSecrets` alignment across `policy` & `audit` (incl. `SessionID`/`DeviceID`/`Result` and stderr DB error logging).
> - **P2 resolved**: `BatchStat` partial errors, `Flush` missing-handle `ENOENT`, `normalizeGuestVirtual` `..` rejection, `exec` `procsByIdem` pruning, daemonized-grandchild non-blocking pipe drain (500ms bounded), `StateDir` unmount-checked cleanup, bounded `namespaceInstance.Stop(ctx)`, Firecracker timeouts/bounded logs + actionable `/dev/kvm` hint.
> - **Remaining environment-gated follow-ups**: real KVM Firecracker microVM boot, real VPS Kiri container run (WSL2 lacks `kiri` and `/dev/kvm`), and compiling/running the updated Rust `fusebox-fused`/`proxy-bash` Linux binaries on a Linux host with Rust installed (all Rust `fusebox-fused` parity items — `symlink`, `link`, `set_mode`, chunked `WriteBuf`, rename tracking, atomic `FS_CREATE`, `O_APPEND` — are implemented in source).

- Repo: devlink123/fuse-box, private, branch `main`, HEAD `e1ac579` (“feat: add CI pipeline, interactive approval/PTY, Firecracker bridges, Win32 jobs, and Rust guest”, 2026-11-28)
- Scope: 124 files, Go 68%, Rust 31.7%, Shell 0.3%. Read-only review, no build, no test run.
- Method: plain file reading only (`muse.read`), three tracks — FUSE/pathmap/cache, sandbox/transport/agent, policy/approval/audit/bash-proxy/protocol.
- Design reference: `docs/fuse-remote-exec-design.md` (FUSE remote-exec design, v9, 810 lines) and the gaps supplement (disconnect/session recovery, credential list).

## Overall

The skeleton matches the design: VM as Claude's sandbox, FUSE mounted outside the sandbox, commands pushed down to the PC as whole processes, Firecracker via jailer with zero NIC + vsock, policy/approval/audit present. Protocol v1 limits match the design: 256 KiB chunks, 64 KiB small files, 1 MiB large-file guard, 4 MiB exec output cap.

The Firecracker path is the least proven part, and the disconnect/retry behaviour does not yet match the supplement. Several write paths and the default policy need hardening before this is used against a real PC.

## P0 — Fix first

### 1. Default policy is allow-by-default, not fail-closed
- `internal/policy/engine.go`: `DefaultConfig()` is `StrictTemplates:false`, path rule `"/" -> rw`, `AllowAllLocalPorts:true`.
- In non-strict mode an unknown executable passes `CheckExec`; only hooks/approval add friction. Fail-closed holds for hooks and for a nil approver, not for the default allow-list.
- Fix: make the default deny-by-default, or at least strict templates + explicit path rules, and require an explicit policy file to open it up.

### 2. proxy-bash enforces no policy itself, and falls back to a real local shell
- `internal/bashproxy/proxy.go` has no `policy.Engine` call and no `FilterEnv`. It relies entirely on the downstream fused/agent to re-check `exec_run`. If that path ever skips `CheckExec`, push-down is unchecked.
- `RunEntrypoint`: if `ControlSock == ""`, it falls back to local bash, unrestricted. A misconfigured/unset socket env in the sandbox gives Claude a real local shell.
- Fix: fail closed when the control socket is absent, and enforce policy + env filtering in the proxy as well as downstream.

### 3. Firecracker guest exec is unauthenticated, unbounded, and unverified at boot
- `internal/sandbox/firecracker.go`: guest-side `handleFirecrackerGuestExec` / `runFirecrackerGuestCommandWithStdin` — no token, no policy, no timeout. stdin/stdout are fully buffered (`bytes.Buffer`, no 4 MiB cap, unlike the agent's `pumpStream`); large stdin/output can OOM the guest. Env is `os.Environ()` + caller env, with only `FUSEBOX_TOKEN` stripped on the host side.
- `Start()`: the 5s virtiofsd-socket poll and 10s API-sock poll both ignore timeout — a dead jailer still returns a live `Instance`, failing only later at vsock dial.
- Guest init (`scripts/build-firecracker-rootfs.sh` + guest init) starts `fusebox-guest-agent` and `fusebox-fused` with `&` and no supervisor; if either dies, the VM keeps running with no workspace/tunnel.
- Fix: authenticate guest exec, add timeout + output cap, verify boot before returning the instance, supervise the two guest daemons.

### 4. Disconnect / retry does not match the supplement
- `internal/transport/client.go`: retry backoffs `[0, 1s, 3s]`, then `StateExpired`. No 60s grace, no ~5-min bounded retry, no mount-`stale` state machine, no reconnect handshake (session id + last confirmed RPC seq), no post-reconnect change summary.
- `internal/bashproxy/proxy.go:execRemote` mints a fresh UUID per call as the idempotency key and never stores/reuses it, so a disconnect-then-retry cannot reconcile by key. Server-side `ExecStatusRequest.IdempotencyKey` exists, but the client never uses it. Lost connection → exit 125, no reattach.
- Idempotency is partial: only `WriteAll, Unlink, Mkdir, Rename` (and exec-start reattach) use it; `WriteAt, Truncate, SetMtime, Flush` have none, so a disconnect-retry can duplicate/lose those. `procsByIdem` entries are never removed.
- Fix: implement the supplement's A-section as specified — 60s grace, bounded ~5-min retry, stale mount, handshake, and reuse the idempotency key across retries.

## P1 — FUSE write / cache correctness

### 5. Rename breaks buffered writes
- `internal/fusefs/fs_linux.go`: `Rename` updates the kernel inode tree via `updateSubtreePath`, but `writeBufHandle.vpath` is a captured string. A file opened for trunc/create, then renamed, then flushed commits `fs.write_all` to the **old** path, resurrecting it. `remoteRWHandle` is safe (uses `handleID`).
- Fix: re-resolve the path at commit time, or invalidate/rebind buffered handles on rename. Rust's `Inodes.rename_prefix` + `bind()` already does the rebind — port that behaviour to Go.

### 6. O_TRUNC / create without a prior read has no optimistic check
- `Open(O_TRUNC)` uses `LastReadMtime`, which is `0` if never read → `expected_mtime_ns=0` = no check (`docs/protocol-v1.md §4`). Direct `> file` through FUSE (not via Edit/Read first) can silently clobber a host-side change. Same for `Setattr` truncate, which passes `expected_mtime_ns: 0` explicitly.
- Fix: on O_TRUNC, stat first to capture the current mtime, or refuse trunc without a prior read.

### 7. Create O_EXCL is a TOCTOU check, not atomic
- `Create` does `Stat` → if exists, `EEXIST`, then `fs.write_all` with an empty file — it never uses `fs.create` / excl. Two concurrent creates can both pass the stat and the last write wins. It also unconditionally writes an empty file on non-excl create, i.e. truncates an existing file before any data is written.
- Fix: use the host `fs.create` excl path atomically.

### 8. Unbounded write buffer, single-RPC commit
- `writeBufHandle` grows without limit and `commit` sends the whole buffer as one `fs.write_all` (base64, no chunking). A large trunc-write buffers in RAM and violates the 256 KiB chunk / 1 MiB guard on the write path; the large-file guard is read-only.
- Fix: chunk writes at 256 KiB, enforce the guard on writes, or stream via `write_at`.

### 9. Large-file guard is bypassable and divergent between Go and Rust
- Go: `tripped` resets on `off==0`, so a retry at offset 0 restarts the slurp; `seqBytesSum` is tracked but never used — the guard keys on `off+len`, not cumulative bytes.
- Rust: `refused_at` is a single offset, not a sticky range — a retry at a different offset ≥ guard may pass.
- Go forwards `O_APPEND` to the host; Rust explicitly does not forward it. The two tracks disagree on append semantics.
- Fix: make the guard sticky per handle in both tracks and agree on one append semantic, with a test covering it.

### 10. Cache invalidation holes
- `internal/cache/layered.go`: `ExecExit` invalidates only the subtree under `ex.Cwd` (or all if empty). A command writing outside its cwd (`-o ../out`, `git`, scripts) leaves stale entries. `fs.watch_event` is the backstop and depends on the host watcher firing.
- `AdaptToRTT` never adjusts `DirTTL` (stays 30s), so directory listings can be 30s stale even at high RTT.
- `InvalidateAll` (reconnect) and `InvalidatePath` do **not** clear `readMt`. A stale `LastReadMtime` survives invalidation; the next write sends an old `expected_mtime_ns` (likely spurious `ESTALE`).
- `PutDir` pre-populates child attrs, but a `GetContent` hit on `Open(O_RDONLY)` is served for up to ContentTTL (5–10s) with no mtime revalidation.
- Fix: invalidate on exec-exit by the paths actually written (watch events), adapt DirTTL, and clear `readMt` on invalidation.

### 11. Reconnect does not reconcile open handles
- `Controller` invalidates cache and re-opens the session on reconnect, but `remoteReadHandle` / `remoteRWHandle` keep old `handleID`s. If the host dropped them, the next `fs.read_at` / `write_at` fails with a mapped errno and there is no reopen/retry. Exec has a poll-ticker `exec.status` reconciliation; FUSE handles have none.
- Fix: reopen handles on reconnect, or fail them explicitly with a re-read path.

### 12. Setattr is inconsistent on buffered handles
- On a `writeBufHandle`, a size-only setattr calls `Stat` on the host to fill the reply, returning the *old* host size/mtime, not the buffered size — `Getattr` special-cases the buffer, `Setattr` does not.
- An mtime-only setattr on a buffered file issues a host `fs.set_mtime` RPC before the buffered content is committed, so it will be overwritten by the later `write_all`.
- `chmod`/`chown` are silently dropped (by design, NTFS) but return success — `chmod +x` on a non-exec-extension file then fails at exec time with no earlier signal.
- Fix: make Setattr respect the buffer, and return an explicit error for chmod/chown instead of silent success.

## P1 — Auth, exposure, and sandbox isolation

### 13. Empty token = open server; agent nil policy is fail-open
- `internal/transport/server.go`: auth only if `AuthToken != ""` (empty = unauthenticated), `CheckOrigin: true` always, no TLS, no message-size limit (`ReadMessage` unbounded), no connection limit.
- `cmd/fusebox-agent`: no token is a valid (unauthenticated) configuration. `internal/agent/agent.go`: `New` defaults to `allowAllPolicy` / `noopAuditor` if caller passes nil.
- `SessionState.peer` is overwritten by the last request — notifications from an exec started by peer A go to peer B after a reconnect/second session with the same ID.
- Fix: require a token, require an explicit policy/auditor, bound message size and connections, pin notifications to the originating peer/session.

### 14. Namespace setup silently degrades
- `internal/sandbox/namespace_linux.go`: errors ignored for hostname, `MS_PRIVATE`, `/dev` binds, `/proc` mount failure (overlay skipped, real `/proc` left), `/sys`, `/tmp`, `/home`; a failed bind leaves an empty dir, not an error. `pivot_root` failure falls back to `chroot` (weaker isolation, old root reachable in principle).
- `/etc` is bind-mounted read-only — host `/etc` contents (incl. hostnames, users, possibly credentials) are visible to the guest.
- Namespace daemon has no auth — any local process that can reach the Unix socket (0600, private state dir, same UID) can send `exec` / `listen_tcp` with an arbitrary payload. No token/session check in the scoped files.
- Fix: fail on setup errors instead of silently degrading, minimise `/etc` exposure, authenticate the namespace daemon socket.

### 15. Seccomp is narrow and conditional
- Only amd64/arm64; other arches return `nil` (no filter, silently). Only installed in the namespace path (not Firecracker guest, not OCI — OCI relies on runtime default, unverified). Allows `unshare, clone, setns, bpf, open_by_handle_at, name_to_handle_at, fanotify, chroot`, etc.
- Fix: fail closed on unsupported arches, and document/verify the OCI default.

### 16. No-KVM / no-/dev/fuse is a hard fail, not a fallback
- Firecracker `Start` errors if `/dev/kvm` is missing; `StartManagedSession` does not retry with another driver. This matches the finding on the review VM (no `/dev/kvm`, no vmx/svm flags).
- Fix: either fall back to namespace/OCI with a clear warning, or fail with a single actionable message naming the missing device.

## P2 — Policy, approval, audit, bash-proxy

### 17. Wrapper / flag bypasses in CheckExec
- `stripLeadingEnvAndWrappers` handles `VAR=` and `env` only — not `sudo` / `time` / `nice` / `bash -c` / `sh -c`. `sudo python -c …` has `exeBase=sudo`, no template, passes non-strict.
- `validateAgainstTemplate` stops at `--`, so flags after `--` are unchecked. `matchesDeniedFlag` short-cluster logic has an early `return false` for `m/W/X/r/C/o` — combined-flag handling is fragile.
- Fix: resolve wrappers recursively, validate after `--`, and add tests for combined flags.

### 18. Hardware-approval keyword matching is substring-based
- `isIrreversibleHardwareCmd` searches the whole raw string for `flash/erase/reset/…` — a path/arg containing `flash` triggers approval (false positive), while an `openocd` invocation with no keyword (e.g. `-f` config that flashes via config file) misses it (false negative). `esptool.py` vs `esptool` naming is inconsistent.
- Fix: match on the parsed command + subcommand, not on raw substrings.

### 19. Two divergent scrubbers; hook input is unscrubbed
- `internal/policy/approval.go:ScrubSecrets` vs `internal/audit/sqlite.go:ScrubSecrets` — different regex sets (audit has `reEnvSecretB64`, policy has bare-`Bearer` and per-arg redaction; audit lacks bare-Bearer). Drift means a secret redacted in approval prompts may leak in audit logs, or vice-versa. Audit also doesn't scrub `SessionID/DeviceID/Result`.
- `internal/policy/engine.go:runHook` marshals the hook input with no `ScrubSecrets` — a command containing a token is handed verbatim to the plugin script. Hook runs via `/bin/sh -c hookCmd`, so a malicious/misconfigured hook string is shell code, and its `RewriteCommand` can rewrite any command.
- Fix: one shared scrubber, scrub hook input, and run hooks without a shell (or validate the hook command).

### 20. Approval chain error semantics are inconsistent
- `ChainApprover`: timeout/error falls through to the next approver instead of denying. In `auto` (webhook → command → TTY) a webhook timeout then prompts on TTY — possibly intended, but a TTY timeout at the end is the only thing that finally denies.
- `auto` with an invalid webhook URL fails `NewApprover` outright (no fallback to TTY), while a merely-unavailable TTY degrades to deny.
- Fix: decide and document one rule — error = deny, or error = fall through — and apply it consistently.

### 21. Env allow-list hole
- `FilterEnv`: `PYTHONPATH` is in the default allow-list, so a guest-controlled `PYTHONPATH` can redirect Python imports on the host; `GOFLAGS` / `CGO_ENABLED` similarly influence builds. If `AllowedEnvVars` is empty, the allow-list is bypassed entirely.
- Fix: drop build-affecting vars from the default allow-list, and treat an empty allow-list as deny-all, not allow-all.

### 22. Sysvirt fabricates when the snapshot is absent/zero
- `internal/bashproxy/sysvirt.go`: `renderFree` / `renderDF` invent 16 GiB/8 GiB and 256 GiB/128 GiB; `renderPS` invents fixed VSZ/RSS/CPU and a fake PID 1; `id` only handles `-u`/`-un` as first arg; `date` supports only `%Y %m %d %H %M %S %Z %z %s`; `normalizeSignal` collapses everything except KILL/INT to SIGTERM.
- `HandleSystemCommand` only intercepts simple single commands — `uname; …` or piped forms bypass it and push the whole string to the host.
- Fix: return an explicit error when there is no snapshot instead of inventing numbers, and handle compound/piped forms.

### 23. Audit gaps
- `Record()` silently drops insert errors (`_ =`); no retention/rotation/size cap in scope.
- `DuckDBAnalyticsSQL` interpolates `jsonlPath` into SQL via `Sprintf` (a quote in the path breaks/injects).
- Fix: surface record errors, add retention, and parameterise the SQL.

### 24. Shim list ≠ push-down list
- `shims.go:DefaultShimNames` omits `python/python3, node, cargo, go, rustc` (all in `alwaysPushDownTools`). A guest process spawning `python3` directly (no shell) runs guest-side, reads `/workspace` via FUSE, and sees guest `os.*` — bypassing push-down and sysvirt.
- Fix: make the shim list and the push-down list a single source of truth.

## P2 — Guest-side validation and vproc

### 25. Guest side does no path validation; host is the only boundary
- `Controller.Stat/ListDir` and all `remoteNode` ops do `path.Clean("/"+…)` only — `..` is silently folded, not rejected as in `mapper.go:NormalizeVirtual`. Reserved-name/case/symlink checks happen only if the host agent enforces them.
- Fix: enforce the same validation in the guest, so a non-conforming/older host cannot silently bypass it.

### 26. vproc is largely fabricated
- `internal/vproc/generator.go`: `RenderCPUInfo` hardcodes `GenuineIntel`, 3200 MHz, 16 MB cache regardless of host; `RenderMemInfo` invents Buffers/Cached as fractions and Swap=0; `RenderLoadAvg` hardcodes `0.20 0.18 0.15`; `RenderUptime` invents idle as 80% of uptime. Only `cpuinfo/meminfo/uptime/loadavg/version` + cpu `online/present` are materialised, and refresh happens only on connect/exec-exit/snapshot, so memory goes stale between commands. `version` embeds `username@hostname`.
- Fix: use real host metrics where available, mark fabricated fields explicitly, and refresh on read.

### 27. FS races / TOCTOU
- `ReadAll`: `Stat` then `ReadFile` with no re-check (file can grow past the guard between them); `WriteAll` mtime-only check (no hash, coarse mtime on Windows); `WriteAt` append is serialised per-handle only, not across handles; `Rename` case-only hop leaves a stray `.fusebox.caserename.*` file on crash between the two renames. `BatchStat` aborts the whole batch on the first non-`NOENT` error. `handleFSFlush` returns `flushed:true` for an unknown handle (masks error).
- Fix: re-check size/mtime after read, use hash where the supplement requires it, and make flush errors visible.

### 28. Session / lifecycle leaks
- `Orchestrator.Close()` removes only `ShortRunDir`; `firecrackerInstance.Stop()` removes only `shortDir`/sockets; namespace `Stop()` removes only daemon sock/short dir. `stateDir`, jail root, `rootfs/`, `home/`, `tmp/` accumulate per session.
- `ManagedSession.Close()` has a 5s ctx for `Stop()` but `namespaceInstance.Stop()` ignores ctx and `Wait()`s the daemon with no timeout. `Agent.Close()` does not wait for running execs beyond `cleanupSession`'s kill.
- Fix: track and clean all per-session dirs, and bound every stop/wait with a timeout.

### 29. Exec completion can hang
- Non-PTY path waits for **all** streams to EOF before `Wait()`; a child that daemonises and inherits stdout/stderr pipes blocks completion indefinitely.
- Fix: close/detach inherited pipes on daemonise, or bound the drain.

### 30. Boot-arg injection
- `BuildFirecrackerConfig`: `SessionID` / `Hostname` are interpolated into the kernel cmdline without escaping/validation (`sanitizeJailerID` is only used for the jailer ID). `--session` is user-supplied in `cmd/fusebox-sandbox`.
- Fix: validate/escape session id and hostname before interpolation.

## Untested / unclear

- E2E test (`test/integration/e2e_linux_test.go`) covers only the namespace driver: FUSE read/write, push-down `python3`/`git`, `uname`/`/proc/cpuinfo`, one port-forward + netns isolation, `openocd` flash denied, audit scrubbing of a planted token, `~/.claude` whitelist. It skips entirely if `/dev/fuse` is missing.
- Not covered: Firecracker (KVM/jailer/vsock/virtiofsd/rootfs), OCI driver, vsock bridges, disconnect/reconnect, idempotency reattach, session expiry, multi-session, large-file/media paths, LSP/DAP/MCP forwarding, Windows paths (Job Object/ConPTY are in other files), Rust guest interop.
- Windows CI tests only `protocol/pathmap/policy/audit/transport/agent/cmd/fusebox-agent` — sysvirt/shim behaviour on Windows is untested in CI. Rust interop is gated (must not print `SKIP interop`).
- Whether the fused/agent side actually calls `CheckExec`/`FilterEnv` on every `exec_run` (proxy doesn't) — not verifiable in the reviewed scope; that is the load-bearing assumption for §2.
- `execRemotePTY` / `runInteractiveShell` internals live in `pty_mode.go` (out of the reviewed scope); PTY fallback, resize and stdin handling not reviewed.
- No `fs.watch` subscribe method in `types.go` (only `WatchEvent` notification); no media-extraction (`read_image/video_info/video_frame`), mirror, or LSP/DAP/MCP methods in v1 — those must go via `net.*` port-forward or are unimplemented.
- `go.mod` pins Go 1.22 and 2024-era deps; no lint / `govulncheck` / dependency-audit step in CI.
- Inode stability is host-dependent and unverified in scope: Go `inodeTable.inoFor` keys on `attr.InoKey` and never evicts; Rust keeps a reverse `ino→path` map. Neither file defines `InoKey` — it comes from the host agent. If `InoKey` is path-derived, a rename mints a new inode and breaks open-fd / hardlink identity. No test in scope covers inode stability across rename.

## Suggested fix order

1. P0 §1–§4: default policy, proxy fail-closed, guest exec auth/timeout/boot verification, disconnect/retry + idempotency reuse.
2. P1 §5–§12: FUSE write/rename/trunc, write chunking, guard parity, cache invalidation, handle reconciliation, Setattr.
3. P1 §13–§16: require token + explicit policy, namespace fail-on-error, seccomp coverage, KVM fallback message.
4. P2 §17–§30: CheckExec wrappers, hardware matching, single scrubber + hook scrubbing, approval semantics, env allow-list, sysvirt, audit, shim list, vproc, races, lifecycle, boot-arg escaping.
5. Tests: add Firecracker boot + guest-exec tests (where KVM exists), disconnect/reconnect + idempotency tests, rename-after-open + O_TRUNC + O_EXCL tests, and a Windows CI job covering bashproxy/fusefs/sandbox.

## What is done well

- `WriteAll` is temp file + fsync + atomic rename + mtime check.
- Approval channels default to deny on timeout/unavailable, with scrubbing and stale-input guards.
- Seccomp blocks the new mount API; namespace e2e covers push-down, port isolation, and audit scrubbing.
- Protocol limits and the single-writer optimistic check are present in the wire format, even where the client-side reuse is missing.
