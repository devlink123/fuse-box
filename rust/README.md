# Fuse-Box guest components in Rust

Drop-in Rust (`fuser` + `tokio`) builds of the two guest-side binaries. The workspace is MIT-licensed; see the repository [LICENSE](../LICENSE).

| Binary | Replaces | Role |
| --- | --- | --- |
| `fusebox-fused` | `cmd/fusebox-fused` | Mounts the host workspace via `/dev/fuse`, keeps the layered cache, serves `ctrl.sock`, forwards TCP ports |
| `proxy-bash` | `cmd/proxy-bash` | `bash`/tool shim that pushes commands down to the host over `ctrl.sock` |

Both speak [`docs/protocol-v1.md`](../docs/protocol-v1.md) against the unmodified Go `fusebox-agent`.
Their `ctrl.sock` traffic is interchangeable with the Go daemon and client. You can mix and match:
Go `proxy-bash` works with Rust `fusebox-fused`, and Rust `proxy-bash` works with Go `fusebox-fused`.

## Build

```bash
cd rust
cargo build --release            # target/release/{fusebox-fused,proxy-bash}
cargo build --release --features fusebox-fused/tls   # adds wss:// (rustls + webpki roots)
```

* Requires Rust 1.75+ and a C linker for the final link only. The FUSE side uses fuser's pure-Rust
  `fusermount3` mount path, so neither libfuse nor pkg-config is needed.
* At runtime the daemon needs `/dev/fuse` and `fusermount3`. `--allow-other` additionally needs
  `user_allow_other` in `/etc/fuse.conf`.

## Usage

`fusebox-fused` accepts the Go flags with Go `flag` semantics: `-flag v`, `-flag=v`, `--flag v`,
booleans as `-flag` / `-flag=false`, and `-h`.

```bash
FUSEBOX_TOKEN=secret fusebox-fused \
  --server ws://10.0.0.1:8765/v1/tunnel \  # alias: --agent
  --mount /workspace \
  --control-sock /tmp/fusebox-ctrl.sock \  # default also from $FUSEBOX_CONTROL_SOCK
  --vproc-dir /tmp/fusebox-vproc \
  --forward 3000 --forward 8080:80 \       # [local:]remote, repeatable; alias: --forward-port
  [--session ID] [--simulated-rtt 50ms] [--allow-other] [--debug-fuse]
```

SIGINT or SIGTERM unmounts the workspace and sends `session.close`. There is no `--cache-dir`:
like the Go daemon, the cache lives in memory only.

`proxy-bash` is a drop-in for `bash` (install it as `bash`/`sh`, or symlink tool names to it the way
Go `PopulateShimDir` does):

```bash
export FUSEBOX_CONTROL_SOCK=/tmp/fusebox-ctrl.sock FUSEBOX_WORKSPACE=/workspace
cd /workspace/src
proxy-bash -c 'cargo test'           # also -lc, -ec, -euc, -o pipefail -c, script.sh args, stdin script
proxy-bash --pty -c 'gdb ./a.out'    # force a host PTY (or FUSEBOX_FORCE_PTY=1)
proxy-bash                           # on a TTY inside the workspace: interactive host `bash -i`
```

* **Routing:** commands run on the host when cwd is inside `$FUSEBOX_WORKSPACE`, when the command
  mentions the workspace path, or when it starts with a toolchain such as git, cargo, or npm.
  Everything else runs on `$FUSEBOX_REAL_BASH`, or falls back to `/usr/bin/bash`, `/bin/bash.real`,
  then `/bin/sh`. Without `FUSEBOX_CONTROL_SOCK` everything runs locally.
* **Virtualized commands:** `uname`, `hostname`, `nproc`, `whoami`, `id`, `free`, `df`, `date`, `ps`
  and `kill <vPID>` are answered from the host snapshot and the session vPID table.
* **Exit codes:** remote exit codes are passed through. Other codes match Go: 126 for a missing
  control socket or a control error, 125 when the connection is lost, and 2 for a bash syntax error.
* **Pipe mode:** stdout and stderr stay separate. Stdin is streamed when it is a pipe or a file.
  `/dev/null` sends EOF immediately, and a terminal is never read. The first SIGINT/SIGTERM is
  forwarded to the host command as an in-band `signal`. If the command hasn't exited after 3
  seconds, or a second signal arrives, proxy-bash drops the connection and the daemon SIGKILLs the
  host process tree. Either way proxy-bash exits with 128+signal. A broken stdout pipe (for
  example `| head`) cancels the host command.
* **PTY mode:** interactive tools are only attached to a host PTY when both stdin and stdout are
  TTYs, unless forced. The local terminal goes into raw mode, keystrokes are sent as in-band
  `stdin`, SIGWINCH becomes `resize` (an `exec.resize` notification), and the merged output is
  written unmodified.

## Architecture

```
crates/
  fusebox-protocol   serde types for every v1 payload, Errno <-> libc, JSON-RPC envelope,
                     Go []byte base64 (base64_bytes), ctrl.sock ControlRequest/ControlStreamFrame
  fusebox-transport  tokio-tungstenite client: Bearer + fusebox.v1 subprotocol, id-multiplexed
                     calls (bounded in-flight), ordered notification dispatch, rpc.cancel on
                     dropped futures, reconnect [0s,1s,3s] that re-runs session.open and retries
                     read-only/idempotent calls, then Expired; TCP PortForwarder (net.*)
  fusebox-fused      Controller (cache, vPID table, /proc overlay, exec routing), fuser
                     Filesystem, ctrl.sock server, Go-compatible flags
  proxy-bash         std-only client (threads + signal-hook): shell arg parsing, routing,
                     sysvirt renderers, pipe/PTY exec, local fallback
```

### FUSE layer

* fuser callbacks run on fuser's session thread, and anything that needs the network is spawned
  onto the tokio runtime. Reply objects are `Send`, so a slow RPC never blocks unrelated operations.
* Kernel attr/entry TTLs are 0 and every open is `FOPEN_DIRECT_IO`. The layered cache is therefore
  the only cache, and it is invalidated on:
  * `fs.watch_event` (the path and its parent listing)
  * local write-through
  * `exec.exit` (the exec's cwd subtree)
  * reconnect (everything)
* **Inodes:** derived from the host `ino_key`, so case-insensitive hosts alias correctly. A
  separate ino→vpath map is rewritten on rename.
* **Open handles** mirror Go's:
  * small files are served from memory via one `fs.open_read` and the content cache
  * large files are read remotely through `fs.read_at`, behind the large-file guard (EFBIG for
    unwindowed slurps past 1 MiB)
  * `O_TRUNC` and newly created files are buffered and committed atomically with `fs.write_all`
    on flush, guarded by `expected_mtime_ns`
  * random-access and append writes go through `fs.open` + `fs.write_at`
* `init` requests `FUSE_ATOMIC_O_TRUNC` and caps `max_write` at 128 KiB, the same as go-fuse.

## Compatibility guarantees

* **Wire format:**
  * Field names, `omitempty` rules and field order follow the Go structs.
  * Go `nil` slices and maps arriving as `null` decode to empty values.
  * Absent results decode to defaults.
  * Envelopes and control frames are byte-identical to Go's `json.Marshal`/`Encoder`. Unit tests
    pin exact Go outputs.
* **`[]byte` fields** (`data`) are standard padded base64:
  * an empty value encodes as `""`
  * `null` decodes to empty
  * embedded `\r\n` is tolerated, like Go's decoder
  * anything else that isn't base64 is rejected
* **Errno:** all 19 names round-trip. libc mapping matches Go `ToSyscallErrno` (ENOTSUP is
  EOPNOTSUPP), and retryability (ENOTCONN, EAGAIN) follows `NewErrnoError`.
* **ctrl.sock:** newline-delimited JSON with the Go ops:
  * `sys_snapshot`, `kill_vpid`, `batch_stat`, `exec_run`, and standalone `exec_resize`
  * in-band `stdin` (data/eof), `resize`/`exec_resize` and `signal` after `exec_run`
  * a `started` frame in PTY mode
  * `timeout_notice` suppressed for PTYs
  * EOF from the caller kills the host process tree (SIGKILL, tree)
  * socket mode is 0666
* **Deliberate differences**, all within the same RPCs:
  * O_APPEND opens aren't forwarded as `append`. The kernel already positions append writes at
    EOF. (The Go agent now also handles an `append` open correctly by emulating append under a
    per-handle lock instead of `O_APPEND`, so either client is safe.)
  * The large-file guard stays tripped for the refused offset, so a kernel short-read retry can't
    slip past it. The Go `fusebox-fused` now behaves the same way (sticky `tripped` handle state).
  * Pipe-mode proxy-bash forwards stdin and signals in-band (Go's client does neither).
  * A local fallback killed by a signal exits 128+signal rather than Go's 255.
  * `--debug-fuse` is accepted but only logs that kernel tracing is unavailable.

## Footprint

Measured on x86_64 WSL2 (kernel 6.6), Go 1.22.12, Rust 1.100 (`opt-level="s"`, fat LTO, strip). Both
daemons were served by the same Go agent:

| | Rust | Go (default) | Go (`-ldflags=-s -w`) |
| --- | ---: | ---: | ---: |
| `fusebox-fused` binary | 1.7 MB | 8.1 MB | 5.5 MB |
| `proxy-bash` binary | 0.6 MB | 5.4 MB | 3.7 MB |
| `fusebox-fused` RSS, idle after mount | 4.7 MB | 6.9 MB | |
| `fusebox-fused` RSS after 200 cold file reads | 4.8 MB | 9.3 MB | |
| 20 × `proxy-bash -c true` round trips | 109 ms | 142 ms | |
| 200 cold reads + `ls` through the mount | 789 ms | 752 ms | |

The Rust binaries are dynamically linked against glibc only (libc, libm, libpthread).

## Tests

```bash
CARGO_TARGET_DIR=/tmp/fusebox-rust-target cargo fmt --manifest-path rust/Cargo.toml --all -- --check
CARGO_TARGET_DIR=/tmp/fusebox-rust-target cargo test --manifest-path rust/Cargo.toml --workspace -- --nocapture
```

* **Unit tests:** base64 vectors, Errno mapping, envelope/control framing against exact Go
  encodings, cache invalidation layers and TTLs, flags, path cleaning, the inode table, shell
  argument parsing, interactive detection, and the sysvirt renderers (including Go time layouts).
* **`fusebox-transport/tests/mock_tunnel.rs`:** runs against an in-process WebSocket server and
  covers 401 mapping to EACCES, out-of-order multiplexing, notifications, reconnect that re-runs
  `session.open` and retries an idempotent call, and `rpc.cancel`.
* **`fusebox-fused/tests/interop_go_agent.rs`:** a live test.
  * **Setup:** builds the Go `fusebox-agent`, `fusebox-fused` and `proxy-bash` under `/tmp/test-go-*`
    and starts the agent with `FUSEBOX_TOKEN=test-secret` on an ephemeral port. It mounts through
    `/dev/fuse` and cleans up via a Drop guard.
  * **FUSE operations:** read, readdir, create, overwrite, append, mkdir, rename, truncate,
    unlink, rmdir, errno mapping, the large-file guard and windowed reads, and host-side
    write/create/delete invalidation via `fs.watch_event`.
  * **proxy-bash:** stdout, stderr and exit codes, flag forms, host file creation, stdin streaming,
    stdin scripts, sysvirt, `ps` + `kill` by vPID, SIGINT propagation, and forced PTY.
  * **Cross matrix:** Go proxy-bash against Rust fusebox-fused, and Rust proxy-bash against Go
    fusebox-fused.
  * The test prints `SKIP` when Go, `/dev/fuse` or `fusermount3` is missing.
