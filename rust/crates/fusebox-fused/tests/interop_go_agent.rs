//! Live interop: Rust `fusebox-fused` + Rust `proxy-bash` against the real Go `fusebox-agent`,
//! plus a cross matrix proving `ctrl.sock` is interchangeable with the Go daemon and client.
//!
//! Requires Go (`$FUSEBOX_GO`, `go` on PATH, or `~/.local/go/bin/go`), `/dev/fuse` and
//! `fusermount3`; the test prints `SKIP` and passes when any of them is missing.

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const TOKEN: &str = "test-secret";
const GO_AGENT: &str = "/tmp/test-go-fusebox-agent";
const GO_FUSED: &str = "/tmp/test-go-fusebox-fused";
/// proxy-bash dispatches on argv[0], so the Go build must keep its real name.
const GO_PROXY_BASH: &str = "/tmp/test-go-proxy-bash/proxy-bash";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn find_go() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("FUSEBOX_GO") {
        return Some(PathBuf::from(p));
    }
    let mut candidates: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).map(|d| d.join("go")).collect())
        .unwrap_or_default();
    if let Some(home) = std::env::var_os("HOME") {
        candidates.push(Path::new(&home).join(".local/go/bin/go"));
    }
    candidates.push("/usr/local/go/bin/go".into());
    candidates.into_iter().find(|p| p.is_file())
}

fn prerequisites() -> Result<PathBuf, String> {
    if !Path::new("/dev/fuse").exists() {
        return Err("/dev/fuse missing".into());
    }
    if ![
        "/usr/bin/fusermount3",
        "/bin/fusermount3",
        "/usr/local/bin/fusermount3",
    ]
    .iter()
    .any(|p| Path::new(p).exists())
    {
        return Err("fusermount3 missing".into());
    }
    find_go().ok_or_else(|| "go toolchain not found".into())
}

/// Builds the Go reference binaries once per test process.
fn go_binaries() -> &'static Result<(), String> {
    static BUILT: OnceLock<Result<(), String>> = OnceLock::new();
    BUILT.get_or_init(|| {
        let go = prerequisites()?;
        for (out, pkg) in [
            (GO_AGENT, "./cmd/fusebox-agent"),
            (GO_FUSED, "./cmd/fusebox-fused"),
            (GO_PROXY_BASH, "./cmd/proxy-bash"),
        ] {
            let started = Instant::now();
            if let Some(parent) = Path::new(out).parent() {
                fs::create_dir_all(parent).map_err(|e| format!("mkdir {parent:?}: {e}"))?;
            }
            let res = Command::new(&go)
                .args(["build", "-o", out, pkg])
                .current_dir(repo_root())
                .env("CGO_ENABLED", "0")
                .output()
                .map_err(|e| format!("run go: {e}"))?;
            if !res.status.success() {
                return Err(format!(
                    "go build {pkg} failed: {}",
                    String::from_utf8_lossy(&res.stderr)
                ));
            }
            eprintln!("[interop] built {out} in {:?}", started.elapsed());
        }
        Ok(())
    })
}

fn proxy_bash_bin() -> PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(locate_or_build_proxy_bash).clone()
}

fn locate_or_build_proxy_bash() -> PathBuf {
    let target_profile_dir = fused_bin().parent().unwrap().to_path_buf();
    let bin = target_profile_dir.join("proxy-bash");
    if bin.is_file() {
        eprintln!("[interop] using {}", bin.display());
        return bin;
    }
    // Running this crate's tests alone: build proxy-bash into a side target dir to avoid the
    // outer cargo's build lock.
    let side = target_profile_dir.join("interop-side");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let st = Command::new(cargo)
        .args(["build", "-p", "proxy-bash", "--manifest-path"])
        .arg(repo_root().join("rust/Cargo.toml"))
        .env("CARGO_TARGET_DIR", &side)
        .status()
        .expect("cargo build proxy-bash");
    assert!(st.success(), "building proxy-bash failed");
    side.join("debug/proxy-bash")
}

fn fused_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_fusebox-fused"))
}

/// Forwards a child's stderr to ours (prefixed) and to a channel for readiness checks.
fn tee_stderr(child: &mut Child, tag: &'static str) -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();
    let stderr = child.stderr.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            eprintln!("[{tag}] {line}");
            let _ = tx.send(line);
        }
    });
    rx
}

fn wait_line(rx: &mpsc::Receiver<String>, needle: &str, timeout: Duration) -> Option<String> {
    let deadline = Instant::now() + timeout;
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match rx.recv_timeout(left) {
            Ok(l) if l.contains(needle) => return Some(l),
            Ok(_) => {}
            Err(_) => return None,
        }
    }
    None
}

fn wait_child(child: &mut Child, timeout: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(Some(st)) = child.try_wait() {
            return Some(st);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn signal(child: &Child, sig: i32) {
    // SAFETY: sends a signal to a child we spawned and have not reaped.
    unsafe {
        libc::kill(child.id() as i32, sig);
    }
}

fn is_mounted(mount: &Path) -> bool {
    let target = mount.to_string_lossy().into_owned();
    fs::read_to_string("/proc/self/mountinfo")
        .map(|m| {
            m.lines()
                .any(|l| l.split(' ').nth(4) == Some(target.as_str()))
        })
        .unwrap_or(false)
}

fn eventually(timeout: Duration, mut f: impl FnMut() -> bool) -> Option<Duration> {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if f() {
            return Some(start.elapsed());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    None
}

#[derive(Clone, Copy, PartialEq)]
enum Daemon {
    Rust,
    Go,
}

/// Go agent + guest daemon on a private host root / mount point; Drop always cleans up.
struct Harness {
    dir: PathBuf,
    host: PathBuf,
    mount: PathBuf,
    sock: PathBuf,
    agent: Option<Child>,
    fused: Option<Child>,
}

impl Harness {
    fn start(daemon: Daemon) -> Harness {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = PathBuf::from(format!(
            "/tmp/fbx-interop-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        let host = dir.join("host");
        let mount = dir.join("mnt");
        fs::create_dir_all(host.join("src")).unwrap();
        fs::create_dir_all(&mount).unwrap();
        let host = fs::canonicalize(&host).unwrap();
        let mut h = Harness {
            sock: dir.join("ctrl.sock"),
            dir,
            host,
            mount,
            agent: None,
            fused: None,
        };

        let mut agent = Command::new(GO_AGENT)
            .args(["--listen", "127.0.0.1:0", "--root"])
            .arg(&h.host)
            .env("FUSEBOX_TOKEN", TOKEN)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn Go fusebox-agent");
        let agent_log = tee_stderr(&mut agent, "go-agent");
        h.agent = Some(agent);
        let line = wait_line(&agent_log, "listening on ws://", Duration::from_secs(20))
            .expect("Go agent did not report its listen address");
        let url = line
            .split_whitespace()
            .find(|w| w.starts_with("ws://"))
            .unwrap()
            .to_string();

        let (bin, tag) = match daemon {
            Daemon::Rust => (fused_bin(), "rust-fused"),
            Daemon::Go => (PathBuf::from(GO_FUSED), "go-fused"),
        };
        let mut fused = Command::new(bin)
            .arg("--server")
            .arg(&url)
            .arg("--mount")
            .arg(&h.mount)
            .arg("--control-sock")
            .arg(&h.sock)
            .arg("--vproc-dir")
            .arg(h.dir.join("vproc"))
            .args(["--session", "interop"])
            .env("FUSEBOX_TOKEN", TOKEN)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn fusebox-fused");
        let fused_log = tee_stderr(&mut fused, tag);
        h.fused = Some(fused);
        wait_line(&fused_log, "fusebox-fused mounted", Duration::from_secs(20))
            .expect("fusebox-fused did not mount");
        assert!(
            eventually(Duration::from_secs(5), || is_mounted(&h.mount)).is_some(),
            "mount point not in mountinfo"
        );
        h
    }

    fn proxy_bash(&self, bin: &Path, args: &[&str], stdin: &[u8], env: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .current_dir(&self.mount)
            .env("FUSEBOX_CONTROL_SOCK", &self.sock)
            .env("FUSEBOX_WORKSPACE", &self.mount)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn proxy-bash");
        let mut input = child.stdin.take().unwrap();
        input.write_all(stdin).unwrap();
        drop(input);
        child.wait_with_output().unwrap()
    }

    fn spawn_proxy_bash(&self, bin: &Path, cmd: &str) -> Child {
        Command::new(bin)
            .args(["-c", cmd])
            .current_dir(&self.mount)
            .env("FUSEBOX_CONTROL_SOCK", &self.sock)
            .env("FUSEBOX_WORKSPACE", &self.mount)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    fn m(&self, rel: &str) -> PathBuf {
        self.mount.join(rel)
    }

    fn h(&self, rel: &str) -> PathBuf {
        self.host.join(rel)
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        if let Some(mut fused) = self.fused.take() {
            signal(&fused, libc::SIGTERM);
            if wait_child(&mut fused, Duration::from_secs(5)).is_none() {
                let _ = fused.kill();
                let _ = fused.wait();
            }
        }
        if is_mounted(&self.mount) {
            let _ = Command::new("fusermount3")
                .arg("-u")
                .arg("-z")
                .arg(&self.mount)
                .status();
        }
        if let Some(mut agent) = self.agent.take() {
            signal(&agent, libc::SIGTERM);
            if wait_child(&mut agent, Duration::from_secs(3)).is_none() {
                let _ = agent.kill();
                let _ = agent.wait();
            }
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn s(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn ready() -> bool {
    if let Err(why) = prerequisites() {
        eprintln!("SKIP interop: {why}");
        return false;
    }
    if let Err(e) = go_binaries() {
        panic!("{e}");
    }
    true
}

fn find_vpid(ps: &str, needle: &str) -> Option<i64> {
    ps.lines()
        .find(|l| l.contains(needle))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|p| p.parse().ok())
}

#[test]
fn rust_fused_fuse_ops_against_go_agent() {
    if !ready() {
        return;
    }
    let h = Harness::start(Daemon::Rust);
    fs::write(h.h("hello.txt"), "hello from host\n").unwrap();
    fs::write(h.h("src/main.go"), "package main\n").unwrap();
    let big: Vec<u8> = (0..3 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    fs::write(h.h("big.bin"), &big).unwrap();
    // Let the watcher's create events settle so they cannot race the assertions below.
    std::thread::sleep(Duration::from_millis(150));

    // read + readdir
    assert_eq!(
        fs::read_to_string(h.m("hello.txt")).unwrap(),
        "hello from host\n"
    );
    let mut names: Vec<String> = fs::read_dir(&h.mount)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["big.bin", "hello.txt", "src"]);
    let md = fs::metadata(h.m("src/main.go")).unwrap();
    assert_eq!(md.len(), 13);
    assert!(fs::metadata(h.m("src")).unwrap().is_dir());

    // create + write, truncating overwrite, append
    fs::write(h.m("new.txt"), "written by rust\n").unwrap();
    assert_eq!(
        fs::read_to_string(h.h("new.txt")).unwrap(),
        "written by rust\n"
    );
    fs::write(h.m("hello.txt"), "overwritten\n").unwrap();
    assert_eq!(
        fs::read_to_string(h.h("hello.txt")).unwrap(),
        "overwritten\n"
    );
    let mut f = OpenOptions::new()
        .append(true)
        .open(h.m("hello.txt"))
        .unwrap();
    f.write_all(b"appended\n").unwrap();
    drop(f);
    assert_eq!(
        fs::read_to_string(h.h("hello.txt")).unwrap(),
        "overwritten\nappended\n"
    );
    assert_eq!(
        fs::read_to_string(h.m("hello.txt")).unwrap(),
        "overwritten\nappended\n"
    );

    // mkdir + rename + truncate + unlink + rmdir
    fs::create_dir_all(h.m("newdir/sub")).unwrap();
    assert!(h.h("newdir/sub").is_dir());
    fs::rename(h.m("new.txt"), h.m("newdir/renamed.txt")).unwrap();
    assert!(!h.h("new.txt").exists());
    assert_eq!(
        fs::read_to_string(h.m("newdir/renamed.txt")).unwrap(),
        "written by rust\n"
    );
    let f = OpenOptions::new()
        .write(true)
        .open(h.m("newdir/renamed.txt"))
        .unwrap();
    f.set_len(7).unwrap();
    drop(f);
    assert_eq!(
        fs::read_to_string(h.h("newdir/renamed.txt")).unwrap(),
        "written"
    );
    assert_eq!(fs::metadata(h.m("newdir/renamed.txt")).unwrap().len(), 7);
    fs::remove_file(h.m("newdir/renamed.txt")).unwrap();
    assert!(!h.h("newdir/renamed.txt").exists());
    assert_eq!(
        fs::metadata(h.m("newdir/renamed.txt")).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    fs::remove_dir(h.m("newdir/sub")).unwrap();
    assert!(!h.h("newdir/sub").exists());

    // errno mapping
    assert_eq!(
        fs::read(h.m("missing.txt")).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    fs::create_dir(h.h("newdir/full")).unwrap();
    fs::write(h.h("newdir/full/x"), "x").unwrap();
    assert_eq!(
        fs::remove_dir(h.m("newdir/full"))
            .unwrap_err()
            .raw_os_error(),
        Some(libc::ENOTEMPTY)
    );
    assert_eq!(
        fs::create_dir(h.m("src")).unwrap_err().kind(),
        std::io::ErrorKind::AlreadyExists
    );

    // large-file guard: unwindowed slurp refused, windowed reads allowed
    assert_eq!(
        fs::read(h.m("big.bin")).unwrap_err().raw_os_error(),
        Some(libc::EFBIG)
    );
    let mut f = fs::File::open(h.m("big.bin")).unwrap();
    f.seek(SeekFrom::Start(2 * 1024 * 1024)).unwrap();
    let mut window = vec![0u8; 64 * 1024];
    f.read_exact(&mut window).unwrap();
    assert_eq!(window, big[2 * 1024 * 1024..2 * 1024 * 1024 + 64 * 1024]);
    let mut tail = vec![0u8; 4096];
    f.read_exact_at(&mut tail, big.len() as u64 - 4096).unwrap();
    assert_eq!(tail, big[big.len() - 4096..]);

    // host-side mutations invalidate the cache via fs.watch_event (well before the 3s TTLs)
    assert_eq!(
        fs::read_to_string(h.m("src/main.go")).unwrap(),
        "package main\n"
    );
    fs::write(h.h("src/main.go"), "package changed\n").unwrap();
    let seen = eventually(Duration::from_secs(2), || {
        fs::read_to_string(h.m("src/main.go")).ok().as_deref() == Some("package changed\n")
    })
    .expect("host write not visible through the mount");
    eprintln!("[interop] host write visible after {seen:?}");
    assert!(seen < Duration::from_millis(1500), "took {seen:?}");

    fs::write(h.h("src/added.rs"), "fn main() {}\n").unwrap();
    let listed = |name: &str| {
        fs::read_dir(h.m("src"))
            .map(|d| d.flatten().any(|e| e.file_name() == name))
            .unwrap_or(false)
    };
    let seen =
        eventually(Duration::from_secs(2), || listed("added.rs")).expect("host create not visible");
    assert!(seen < Duration::from_millis(1500), "took {seen:?}");
    fs::remove_file(h.h("src/added.rs")).unwrap();
    let seen = eventually(Duration::from_secs(2), || !listed("added.rs"))
        .expect("host delete not visible");
    assert!(seen < Duration::from_millis(1500), "took {seen:?}");
}

#[test]
fn rust_proxy_bash_against_rust_fused_and_go_agent() {
    if !ready() {
        return;
    }
    let h = Harness::start(Daemon::Rust);
    let pb = proxy_bash_bin();
    fs::write(h.h("hello.txt"), "hi\n").unwrap();

    let out = h.proxy_bash(&pb, &["-c", "echo hello-from-rust && pwd && ls"], b"", &[]);
    let stdout = s(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", s(&out.stderr));
    let mut lines = stdout.lines();
    assert_eq!(lines.next(), Some("hello-from-rust"));
    assert_eq!(lines.next(), Some(h.host.to_str().unwrap()));
    assert!(stdout.lines().any(|l| l == "hello.txt"), "{stdout}");
    assert_eq!(s(&out.stderr), "");

    // stderr separation + exit code, bash-style flags
    let out = h.proxy_bash(&pb, &["-euc", "echo out; echo oops >&2; exit 7"], b"", &[]);
    assert_eq!(out.status.code(), Some(7));
    assert_eq!(s(&out.stdout), "out\n");
    assert_eq!(s(&out.stderr), "oops\n");
    let out = h.proxy_bash(&pb, &["-o", "pipefail", "-c", "false | true"], b"", &[]);
    assert_eq!(out.status.code(), Some(1));

    // host file creation is visible on the host and (after exec.exit invalidation) via FUSE
    let out = h.proxy_bash(&pb, &["-c", "echo made-by-proxy > created.txt"], b"", &[]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        fs::read_to_string(h.h("created.txt")).unwrap(),
        "made-by-proxy\n"
    );
    assert_eq!(
        fs::read_to_string(h.m("created.txt")).unwrap(),
        "made-by-proxy\n"
    );

    // stdin forwarding (in-band `stdin` frames + EOF)
    let out = h.proxy_bash(&pb, &["-c", "wc -l"], b"a\nb\nc\n", &[]);
    assert_eq!(s(&out.stdout).trim(), "3");
    // script on stdin
    let out = h.proxy_bash(&pb, &[], b"echo from-stdin-script\n", &[]);
    assert_eq!(s(&out.stdout), "from-stdin-script\n");

    // sysvirt answered from the host snapshot
    let out = h.proxy_bash(&pb, &["-c", "nproc"], b"", &[]);
    assert!(s(&out.stdout).trim().parse::<u32>().unwrap() > 0);
    let out = h.proxy_bash(&pb, &["-c", "uname -m"], b"", &[]);
    assert_eq!(s(&out.stdout), "x86_64\n");

    // ps + kill by vPID
    let mut bg = h.spawn_proxy_bash(&pb, "sleep 31");
    let mut vpid = None;
    eventually(Duration::from_secs(5), || {
        let out = h.proxy_bash(&pb, &["-c", "ps aux"], b"", &[]);
        vpid = find_vpid(&s(&out.stdout), "sleep 31");
        vpid.is_some()
    })
    .expect("sleep not listed by ps");
    let vpid = vpid.unwrap();
    assert!(vpid >= 1200);
    let out = h.proxy_bash(&pb, &["-c", &format!("kill -9 {vpid}")], b"", &[]);
    assert_eq!(out.status.code(), Some(0), "{}", s(&out.stderr));
    let st = wait_child(&mut bg, Duration::from_secs(5)).expect("killed command still running");
    assert_ne!(st.code(), Some(0));

    // SIGINT to proxy-bash is forwarded and the host process goes away
    let mut bg = h.spawn_proxy_bash(&pb, "sleep 32");
    eventually(Duration::from_secs(5), || {
        let out = h.proxy_bash(&pb, &["-c", "ps aux"], b"", &[]);
        find_vpid(&s(&out.stdout), "sleep 32").is_some()
    })
    .expect("sleep not listed by ps");
    let t0 = Instant::now();
    signal(&bg, libc::SIGINT);
    let st = wait_child(&mut bg, Duration::from_secs(6)).expect("proxy-bash ignored SIGINT");
    eprintln!(
        "[interop] SIGINT round trip {:?} -> {:?}",
        t0.elapsed(),
        st.code()
    );
    assert_eq!(st.code(), Some(130));
    eventually(Duration::from_secs(5), || {
        let out = h.proxy_bash(&pb, &["-c", "ps aux"], b"", &[]);
        find_vpid(&s(&out.stdout), "sleep 32").is_none()
    })
    .expect("host process survived SIGINT");

    // forced PTY mode: host command sees a terminal, output streamed back merged
    let out = h.proxy_bash(
        &pb,
        &["--pty", "-c", "tty; echo pty-ok >&2"],
        b"",
        &[("TERM", "xterm-256color")],
    );
    let stdout = s(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout} / {}", s(&out.stderr));
    assert!(stdout.contains("/dev/pts/"), "{stdout:?}");
    assert!(
        stdout.contains("pty-ok"),
        "stderr must merge into stdout: {stdout:?}"
    );
}

#[test]
fn ctrl_sock_is_interchangeable_between_go_and_rust() {
    if !ready() {
        return;
    }
    let pb_rust = proxy_bash_bin();
    let pb_go = PathBuf::from(GO_PROXY_BASH);
    let script = "echo out-$((6*7)); echo err >&2; exit 3";

    // Go proxy-bash -> Rust fusebox-fused
    let h = Harness::start(Daemon::Rust);
    let out = h.proxy_bash(&pb_go, &["-c", script], b"", &[]);
    assert_eq!(
        (out.status.code(), s(&out.stdout), s(&out.stderr)),
        (Some(3), "out-42\n".into(), "err\n".into())
    );
    let out = h.proxy_bash(&pb_go, &["-c", "uname -m && nproc"], b"", &[]);
    assert_eq!(out.status.code(), Some(0));
    let out = h.proxy_bash(&pb_go, &["-c", "ps"], b"", &[]);
    assert!(s(&out.stdout).contains("/bin/proxy-bash"));
    drop(h);

    // Rust proxy-bash -> Go fusebox-fused
    let h = Harness::start(Daemon::Go);
    let out = h.proxy_bash(&pb_rust, &["-c", script], b"", &[]);
    assert_eq!(
        (out.status.code(), s(&out.stdout), s(&out.stderr)),
        (Some(3), "out-42\n".into(), "err\n".into())
    );
    let out = h.proxy_bash(&pb_rust, &["-c", "wc -c"], b"12345", &[]);
    assert_eq!(s(&out.stdout).trim(), "5");
    let out = h.proxy_bash(&pb_rust, &["-c", "date -u +%Y"], b"", &[]);
    assert_eq!(s(&out.stdout).trim().len(), 4);
    let out = h.proxy_bash(
        &pb_rust,
        &["-c", "echo via-go-fuse > g.txt && cat g.txt"],
        b"",
        &[],
    );
    assert_eq!(s(&out.stdout), "via-go-fuse\n");
    assert_eq!(fs::read_to_string(h.m("g.txt")).unwrap(), "via-go-fuse\n");
}
