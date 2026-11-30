//! Push-down execution over `ctrl.sock` (Go `internal/bashproxy/{proxy,pty_mode}.go`).

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::fd::RawFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fusebox_protocol::control::{
    self, ControlRequest, ControlStreamFrame, SysSnapshotResult, MAX_LINE_BYTES,
};
use fusebox_protocol::{AuditReportNotification, PtyOptions};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM, SIGWINCH};
use signal_hook::iterator::Signals;

use crate::shell::{self, ParsedShellArgs};
use crate::sysvirt;
use crate::term;
use crate::venue::{self, VenueConfig, VenueInput, VenueKind};

pub const ENV_CONTROL_SOCK: &str = "FUSEBOX_CONTROL_SOCK";
pub const ENV_WORKSPACE_MOUNT: &str = "FUSEBOX_WORKSPACE";
pub const ENV_REAL_BASH: &str = "FUSEBOX_REAL_BASH";

/// After forwarding SIGINT/SIGTERM in-band, wait this long for the host command to exit before
/// dropping the connection (which makes the controller SIGKILL the whole host process tree).
const SIGNAL_GRACE: Duration = Duration::from_secs(3);

pub type Env = Vec<(String, String)>;

/// Unbuffered writer over a raw descriptor (stdout/stderr) so streamed output is never held back.
pub struct FdWriter(pub RawFd);

impl Write for FdWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // SAFETY: writes from a valid slice to a descriptor owned by the process.
        let n = unsafe { libc::write(self.0, buf.as_ptr().cast(), buf.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Runner {
    pub control_sock: String,
    pub workspace_mount: String,
    pub real_bash: String,
    /// `FUSEBOX_FORCE_PTY=1`: attach every pushed-down command to a host pseudo-terminal.
    pub force_pty: bool,
    pub allow_local_fallback: bool,
}

/// Per-call terminal state.
#[derive(Debug, Clone, Copy, Default)]
pub struct Invocation {
    pub force_pty: bool,
    pub stdin_tty: bool,
    pub stdout_tty: bool,
}

impl Invocation {
    pub fn detect(force_pty: bool) -> Invocation {
        Invocation {
            force_pty,
            stdin_tty: term::is_terminal(0),
            stdout_tty: term::is_terminal(1),
        }
    }

    pub fn interactive_tty(&self) -> bool {
        self.stdin_tty && self.stdout_tty
    }

    /// Non-interactive automation (pipes, agents' `bash -c`) stays on the pipe path unless forced.
    pub fn wants_pty(&self, words: &[String], interactive_hint: bool) -> bool {
        self.force_pty
            || (self.interactive_tty()
                && (interactive_hint || shell::is_interactive_command(words)))
    }

    fn terminal_size(&self) -> (u16, u16) {
        [(self.stdout_tty, 1), (self.stdin_tty, 0)]
            .iter()
            .filter(|(tty, _)| *tty)
            .find_map(|(_, fd)| term::winsize(*fd))
            .unwrap_or((24, 80))
    }
}

impl Runner {
    pub fn from_env(env: &Env) -> Runner {
        let get = |k: &str| shell::lookup_env(env, k).unwrap_or("").to_string();
        let ws = get(ENV_WORKSPACE_MOUNT);
        let ws = if ws.is_empty() {
            "/workspace".into()
        } else {
            ws
        };
        let ws = shell::clean_path(&format!("/{}", ws.trim_start_matches('/')));
        let mut real_bash = get(ENV_REAL_BASH);
        if real_bash.is_empty() {
            real_bash = ["/usr/bin/bash", "/bin/bash.real", "/bin/sh"]
                .iter()
                .find(|c| std::fs::metadata(c).is_ok_and(|m| !m.is_dir()))
                .map(|c| c.to_string())
                .unwrap_or_default();
        }
        let allow_local_fallback = shell::lookup_env(env, venue::ENV_ALLOW_LOCAL_FALLBACK)
            .is_some_and(|v| {
                matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            });
        Runner {
            control_sock: get(ENV_CONTROL_SOCK),
            workspace_mount: ws,
            real_bash,
            force_pty: shell::env_forces_pty(env),
            allow_local_fallback,
        }
    }

    /// Handles invocation as bash/sh/proxy-bash (`-c`, script, stdin) or as a PATH tool shim.
    pub fn run_entrypoint(&self, argv0: &str, args: &[String], cwd: &str, env: &Env) -> i32 {
        let invoked_as = shell::normalize_command_binary(argv0);
        let is_shell = matches!(invoked_as.as_str(), "bash" | "sh" | "proxy-bash");
        let mut force_pty = self.force_pty || shell::env_forces_pty(env);
        let mut args = args;
        if is_shell {
            let (rest, flagged) = shell::strip_pty_flags(args);
            args = rest;
            force_pty |= flagged;
        }
        let inv = Invocation::detect(force_pty);
        if self.control_sock.is_empty() {
            let env_allow =
                shell::lookup_env(env, venue::ENV_ALLOW_LOCAL_FALLBACK).is_some_and(|v| {
                    matches!(
                        v.trim().to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes" | "on"
                    )
                });
            if self.allow_local_fallback || env_allow {
                if is_shell {
                    return self.exec_local_bash(args, cwd, Stdio::inherit());
                }
                return self.exec_local_tool(&invoked_as, args, cwd, env, Stdio::inherit());
            }
            eprintln!(
                "fusebox: FUSEBOX_CONTROL_SOCK is not set; refusing unrestricted local execution"
            );
            return 126;
        }
        if is_shell {
            return self.run_as_shell(args, cwd, env, inv);
        }
        self.run_shim_tool(&invoked_as, args, cwd, env, inv)
    }

    fn run_as_shell(&self, args: &[String], cwd: &str, env: &Env, inv: Invocation) -> i32 {
        let ParsedShellArgs {
            has_cmd,
            command,
            directives,
            syntax_err,
        } = shell::parse_shell_args(args);
        if !syntax_err.is_empty() {
            eprintln!("{syntax_err}");
            return 2;
        }
        let mut command = command;
        let mut stdin_available = true;
        if !has_cmd {
            if inv.interactive_tty() || inv.force_pty {
                return self.run_interactive_shell(args, cwd, env, inv);
            }
            // Stdin-fed bash: the script comes from stdin.
            let mut buf = Vec::new();
            if io::stdin().read_to_end(&mut buf).is_err() {
                return 0;
            }
            command = String::from_utf8_lossy(&buf).into_owned();
            if command.trim().is_empty() {
                return 0;
            }
            stdin_available = false;
        }
        let hint = shell::has_interactive_shell_flag(args);
        self.execute_with_directives(
            &command,
            &directives,
            if has_cmd { Some(args) } else { None },
            cwd,
            env,
            inv,
            hint,
            stdin_available,
        )
    }

    /// Host interactive bash in a PTY when cwd is inside the workspace, else a local shell.
    fn run_interactive_shell(&self, args: &[String], cwd: &str, env: &Env, inv: Invocation) -> i32 {
        match self.guest_dir_to_virtual(cwd) {
            (v_cwd, true) => self.exec_remote_pty("bash -i", &[], &v_cwd, env, inv),
            _ => self.exec_local_bash(args, cwd, Stdio::inherit()),
        }
    }

    fn resolve_venue_config(&self, env: &Env) -> VenueConfig {
        let remote = if !self.control_sock.is_empty() {
            self.fetch_snapshot().ok().and_then(|s| s.venue_config)
        } else {
            None
        };
        VenueConfig::merge(&self.workspace_mount, remote.as_ref(), env)
    }

    fn run_shim_tool(
        &self,
        tool: &str,
        args: &[String],
        cwd: &str,
        env: &Env,
        inv: Invocation,
    ) -> i32 {
        if shell::is_system_virt_tool(tool) {
            if let Some(rc) = self.try_system_command(tool, args) {
                return rc;
            }
        }
        let vcfg = self.resolve_venue_config(env);
        let decision = venue::classify_venue(
            &VenueInput {
                tool: Some(tool),
                argv: args,
                command_str: "",
                cwd,
                env,
                has_shell_meta: false,
                directives: &[],
            },
            &vcfg,
        );
        match decision.venue {
            VenueKind::Reject => {
                eprintln!("{}", decision.reject_message);
                return 126;
            }
            VenueKind::Container => {
                return self.exec_local_tool(tool, args, cwd, env, Stdio::inherit());
            }
            VenueKind::Host => {}
        }

        let mut parts = vec![tool.to_string()];
        parts.extend(args.iter().map(|a| shell::shell_quote(a)));
        let full = parts.join(" ");
        let (v_cwd, inside) = self.guest_dir_to_virtual(cwd);
        let v_cwd = if inside { v_cwd } else { "/".into() };
        let argv = if decision.direct_argv.is_empty() {
            let mut v = vec![tool.to_string()];
            v.extend_from_slice(args);
            v
        } else {
            decision.direct_argv
        };
        let shell_mode = if decision.preferred_shell.is_empty() {
            "none"
        } else {
            decision.preferred_shell.as_str()
        };
        if inv.wants_pty(&argv, false) {
            return self.exec_remote_pty_with(&full, &argv, &v_cwd, env, &vcfg, shell_mode, inv);
        }
        self.exec_remote_with(&full, &argv, &v_cwd, env, &vcfg, shell_mode, true)
    }

    fn send_audit_report(&self, report: &AuditReportNotification) {
        let mut req = ControlRequest::op(control::OP_AUDIT_REPORT);
        req.category = report.category.clone();
        req.operation = report.operation.clone();
        req.path = report.path.clone();
        req.command = report.command.clone();
        req.detail = report.detail.clone();
        req.bytes = report.bytes;
        req.duration_ms = report.duration_ms;
        req.errno = report.errno.clone();
        let _ = self.request_one(&req);
    }

    fn try_system_command(&self, exe: &str, args: &[String]) -> Option<i32> {
        let started = Instant::now();
        let snap = self.fetch_snapshot().ok()?;
        let mut kill = |vpid: i64, sig: &str| self.send_kill_vpid(vpid, sig);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let cmdline = if args.is_empty() {
            exe.to_string()
        } else {
            format!("{exe} {}", args.join(" "))
        };
        let rc = sysvirt::handle_system_command(exe, args, &snap, &mut kill, &mut out, &mut err)?;
        self.send_audit_report(&AuditReportNotification {
            category: "sys".into(),
            operation: "sys.virtual_cmd".into(),
            command: cmdline,
            detail: format!("exit={rc}"),
            bytes: (out.len() + err.len()) as i64,
            duration_ms: started.elapsed().as_millis() as i64,
            ..Default::default()
        });
        let _ = io::stdout().write_all(&out);
        let _ = io::stderr().write_all(&err);
        Some(rc)
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_with_directives(
        &self,
        command: &str,
        directives: &[String],
        orig_args: Option<&[String]>,
        cwd: &str,
        env: &Env,
        inv: Invocation,
        interactive_hint: bool,
        stdin_available: bool,
    ) -> i32 {
        let trimmed = command.trim();
        if trimmed.is_empty() {
            return 0;
        }
        // Simple single commands (no pipes/redirections/chains) may be system-virtualized.
        if !shell::has_complex_shell_syntax(trimmed) {
            let words = shell::simple_fields(trimmed);
            if let Some(first) = words.first() {
                let exe = shell::normalize_command_binary(first);
                if shell::is_system_virt_tool(&exe) {
                    if let Some(rc) = self.try_system_command(&exe, &words[1..]) {
                        return rc;
                    }
                }
            }
        }

        let vcfg = self.resolve_venue_config(env);
        let has_meta = shell::has_complex_shell_syntax(trimmed);
        let decision = venue::classify_venue(
            &VenueInput {
                tool: None,
                argv: &[],
                command_str: trimmed,
                cwd,
                env,
                has_shell_meta: has_meta,
                directives,
            },
            &vcfg,
        );
        let use_pty = inv.wants_pty(&shell::simple_fields(trimmed), interactive_hint);

        match decision.venue {
            VenueKind::Reject => {
                eprintln!("{}", decision.reject_message);
                return 126;
            }
            VenueKind::Container => {
                let stdin = if use_pty && stdin_available {
                    Stdio::inherit()
                } else {
                    Stdio::null()
                };
                if let Some(orig) = orig_args.filter(|a| !a.is_empty()) {
                    return self.exec_local_bash(orig, cwd, stdin);
                }
                let mut local = directives.to_vec();
                local.push(command.to_string());
                let local_cmd = if directives.is_empty() {
                    command.to_string()
                } else {
                    local.join("\n")
                };
                return self.exec_local_bash(&["-c".to_string(), local_cmd], cwd, stdin);
            }
            VenueKind::Host => {}
        }

        let (v_cwd, inside) = self.guest_dir_to_virtual(cwd);
        let v_cwd = if inside { v_cwd } else { "/".into() };

        let mut remote = command.to_string();
        if !directives.is_empty() && (has_meta || shell::has_non_errexit_directive(directives)) {
            let mut all = directives.to_vec();
            all.push(command.to_string());
            remote = all.join("\n");
        }
        let mut shell_mode = if decision.preferred_shell.is_empty() {
            "auto"
        } else {
            decision.preferred_shell.as_str()
        };
        let direct_argv: Vec<String> =
            if decision.use_direct_argv && !decision.direct_argv.is_empty() {
                shell_mode = "none";
                decision.direct_argv
            } else {
                Vec::new()
            };
        if use_pty {
            return self.exec_remote_pty_with(
                &remote,
                &direct_argv,
                &v_cwd,
                env,
                &vcfg,
                shell_mode,
                inv,
            );
        }
        self.exec_remote_with(
            &remote,
            &direct_argv,
            &v_cwd,
            env,
            &vcfg,
            shell_mode,
            stdin_available,
        )
    }

    pub fn guest_dir_to_virtual(&self, cwd: &str) -> (String, bool) {
        if cwd.is_empty() {
            return ("/".into(), false);
        }
        let cleaned = shell::clean_path(&cwd.replace('\\', "/"));
        if cleaned == self.workspace_mount {
            return ("/".into(), true);
        }
        match cleaned.strip_prefix(&self.workspace_mount) {
            Some(rest) if rest.starts_with('/') => (rest.to_string(), true),
            _ => ("/".into(), false),
        }
    }

    fn dial(&self) -> io::Result<UnixStream> {
        UnixStream::connect(&self.control_sock)
    }

    fn request_one(&self, req: &ControlRequest) -> io::Result<ControlStreamFrame> {
        let mut conn = self.dial()?;
        conn.write_all(&control::encode_line(req))?;
        FrameReader::new(conn.try_clone()?)
            .next_frame()
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "EOF"))
    }

    pub fn fetch_snapshot(&self) -> io::Result<SysSnapshotResult> {
        let f = self.request_one(&ControlRequest::op(control::OP_SYS_SNAPSHOT))?;
        match f.snapshot {
            Some(s) if f.kind != control::KIND_ERROR => Ok(s),
            _ => Err(io::Error::other(f.message)),
        }
    }

    pub fn send_kill_vpid(&self, vpid: i64, sig: &str) -> Result<(), String> {
        let mut req = ControlRequest::op(control::OP_KILL_VPID);
        req.vpid = vpid;
        req.signal = sig.to_string();
        match self.request_one(&req) {
            Ok(f) if f.kind == control::KIND_ERROR => Err(f.message),
            Ok(_) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    fn exec_request_with(
        &self,
        command: &str,
        argv: &[String],
        v_cwd: &str,
        env: &Env,
        vcfg: &VenueConfig,
        shell_mode: &str,
        idem_prefix: &str,
    ) -> ControlRequest {
        let mut req = ControlRequest::op(control::OP_EXEC_RUN);
        req.command = command.to_string();
        req.argv = argv.to_vec();
        req.cwd = v_cwd.to_string();
        req.env = venue::filter_and_classify_guest_env(env, vcfg);
        req.shell = shell_mode.into();
        req.idempotency_key = format!("{idem_prefix}{}", uuid::Uuid::new_v4());
        req
    }

    /// Pipe mode: separate stdout/stderr; SIGINT/SIGTERM are forwarded in-band as `exec.signal`
    /// and the host process tree is killed if the command does not exit within [`SIGNAL_GRACE`].
    pub fn exec_remote(
        &self,
        command: &str,
        argv: &[String],
        v_cwd: &str,
        env: &Env,
        stdin_available: bool,
    ) -> i32 {
        let vcfg = VenueConfig::defaults(&self.workspace_mount);
        self.exec_remote_with(command, argv, v_cwd, env, &vcfg, "auto", stdin_available)
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_remote_with(
        &self,
        command: &str,
        argv: &[String],
        v_cwd: &str,
        env: &Env,
        vcfg: &VenueConfig,
        shell_mode: &str,
        stdin_available: bool,
    ) -> i32 {
        let req = self.exec_request_with(command, argv, v_cwd, env, vcfg, shell_mode, "pbash-");
        let conn = match self.dial() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("fusebox: host proxy unavailable ({e})");
                return 126;
            }
        };
        let session = match Session::start(conn, &req) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("fusebox: failed to send exec request: {e}");
                return 126;
            }
        };
        let signals = session.watch_signals(&[SIGINT, SIGTERM, SIGHUP], None);
        if stdin_available {
            session.forward_stdin(StdinPolicy::PipesOnly);
        }
        let (mut out, mut err) = (FdWriter(1), FdWriter(2));
        let rc = session.pump(|f| match f.kind.as_str() {
            control::KIND_STDOUT => write_or_pipe(&mut out, &f.data),
            control::KIND_STDERR => write_or_pipe(&mut err, &f.data),
            control::KIND_TIMEOUT_NOTICE => write_or_pipe(&mut err, f.message.as_bytes()),
            control::KIND_EXIT => Flow::Exit(f.exit_code),
            control::KIND_ERROR => {
                let _ = writeln!(err, "{}", f.message);
                Flow::Exit(126)
            }
            _ => Flow::Continue,
        });
        if let Some(h) = signals {
            h.close();
        }
        match rc {
            Some(code) => session.adjust_exit(code),
            None => session.lost("\n"),
        }
    }

    /// PTY mode: local terminal in raw mode, keystrokes stream as `stdin`, SIGWINCH becomes
    /// `resize`, and the merged output is written unmodified.
    pub fn exec_remote_pty(
        &self,
        command: &str,
        argv: &[String],
        v_cwd: &str,
        env: &Env,
        inv: Invocation,
    ) -> i32 {
        let vcfg = VenueConfig::defaults(&self.workspace_mount);
        self.exec_remote_pty_with(command, argv, v_cwd, env, &vcfg, "auto", inv)
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_remote_pty_with(
        &self,
        command: &str,
        argv: &[String],
        v_cwd: &str,
        env: &Env,
        vcfg: &VenueConfig,
        shell_mode: &str,
        inv: Invocation,
    ) -> i32 {
        let conn = match self.dial() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("fusebox: host proxy unavailable ({e})");
                return 126;
            }
        };
        let term_name = shell::lookup_env(env, "TERM")
            .map(str::to_string)
            .filter(|t| !t.is_empty())
            .or_else(|| std::env::var("TERM").ok())
            .unwrap_or_default();
        let (rows, cols) = inv.terminal_size();
        let mut req =
            self.exec_request_with(command, argv, v_cwd, env, vcfg, shell_mode, "pbash-pty-");
        req.pty = Some(PtyOptions {
            rows,
            cols,
            term: term_name,
        });
        let session = match Session::start(conn, &req) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("fusebox: failed to send exec request: {e}");
                return 126;
            }
        };
        let raw = if inv.stdin_tty {
            term::RawMode::enable(0)
        } else {
            None
        };
        let tty_fd = if inv.stdout_tty {
            Some(1)
        } else if inv.stdin_tty {
            Some(0)
        } else {
            None
        };
        // Raw mode disables ISIG, so only external signals arrive here.
        let signals = session.watch_signals(&[SIGINT, SIGTERM, SIGHUP, SIGWINCH], tty_fd);
        session.forward_stdin(StdinPolicy::Always);
        let (mut out, mut err) = (FdWriter(1), FdWriter(2));
        let rc = session.pump(|f| match f.kind.as_str() {
            control::KIND_STDOUT | control::KIND_STDERR => write_or_pipe(&mut out, &f.data),
            control::KIND_EXIT => Flow::Exit(f.exit_code),
            control::KIND_ERROR => {
                let _ = write!(err, "{}\r\n", f.message);
                Flow::Exit(126)
            }
            _ => Flow::Continue,
        });
        if let Some(h) = signals {
            h.close();
        }
        drop(raw);
        match rc {
            Some(code) => session.adjust_exit(code),
            None => session.lost("\r\n"),
        }
    }

    pub fn exec_local_tool(
        &self,
        tool: &str,
        args: &[String],
        cwd: &str,
        env: &Env,
        stdin: Stdio,
    ) -> i32 {
        let self_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()));
        let mut clean_path = String::new();
        let mut filtered_env: Vec<(String, String)> = Vec::with_capacity(env.len());
        let mut saw_path = false;
        for (k, v) in env {
            if k == "PATH" {
                saw_path = true;
                let kept: Vec<&str> = v
                    .split(':')
                    .filter(|p| {
                        !p.is_empty()
                            && *p != "/opt/fusebox/shims"
                            && self_dir.as_deref() != Some(std::path::Path::new(p))
                    })
                    .collect();
                clean_path = kept.join(":");
                filtered_env.push((k.clone(), clean_path.clone()));
            } else {
                filtered_env.push((k.clone(), v.clone()));
            }
        }
        if !saw_path {
            clean_path = "/usr/local/bin:/usr/bin:/bin".into();
            filtered_env.push(("PATH".into(), clean_path.clone()));
        }
        let bin = if tool.contains('/') {
            tool.to_string()
        } else {
            let mut found = String::new();
            for dir in clean_path.split(':') {
                if dir.is_empty() {
                    continue;
                }
                let cand = std::path::Path::new(dir).join(tool);
                if std::fs::metadata(&cand).is_ok_and(|m| !m.is_dir()) {
                    found = cand.to_string_lossy().into_owned();
                    break;
                }
            }
            found
        };
        if bin.is_empty() {
            eprintln!("{tool}: command not found");
            return 127;
        }
        let mut cmd = Command::new(&bin);
        cmd.args(args).stdin(stdin).env_clear().envs(filtered_env);
        if !cwd.is_empty() {
            cmd.current_dir(cwd);
        }
        match cmd.status() {
            Ok(st) => st.code().unwrap_or_else(|| 128 + st.signal().unwrap_or(0)),
            Err(e) => {
                eprintln!("{tool}: {e}");
                127
            }
        }
    }

    pub fn exec_local_bash(&self, args: &[String], cwd: &str, stdin: Stdio) -> i32 {
        let mut sh = if self.real_bash.is_empty() {
            "/bin/sh".to_string()
        } else {
            self.real_bash.clone()
        };
        // Never recurse into ourselves if FUSEBOX_REAL_BASH points back at proxy-bash.
        if let (Ok(me), Ok(target)) = (
            std::env::current_exe().and_then(std::fs::canonicalize),
            std::fs::canonicalize(&sh),
        ) {
            if me == target {
                sh = "/bin/sh".into();
            }
        }
        let mut cmd = Command::new(&sh);
        cmd.args(args).stdin(stdin);
        if !cwd.is_empty() {
            cmd.current_dir(cwd);
        }
        match cmd.status() {
            Ok(st) => st.code().unwrap_or_else(|| 128 + st.signal().unwrap_or(0)),
            Err(e) => {
                eprintln!("bash: {e}");
                127
            }
        }
    }
}

enum Flow {
    Continue,
    Exit(i32),
}

fn write_or_pipe(w: &mut FdWriter, data: &[u8]) -> Flow {
    match w.write_all(data) {
        // Our reader went away (e.g. `| head`): behave like a SIGPIPE'd bash.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Flow::Exit(128 + libc::SIGPIPE),
        _ => Flow::Continue,
    }
}

#[derive(Clone, Copy, PartialEq)]
enum StdinPolicy {
    /// PTY mode: always stream stdin (keystrokes).
    Always,
    /// Pipe mode: only stream pipes/files (never steal a terminal's typeahead); `/dev/null`
    /// yields an immediate EOF.
    PipesOnly,
}

struct FrameReader {
    rd: BufReader<UnixStream>,
}

impl FrameReader {
    fn new(conn: UnixStream) -> FrameReader {
        FrameReader {
            rd: BufReader::with_capacity(64 * 1024, conn),
        }
    }

    /// Next decodable frame; `None` on EOF, read error, or an over-long line.
    fn next_frame(&mut self) -> Option<ControlStreamFrame> {
        let mut line = Vec::new();
        loop {
            line.clear();
            let n = (&mut self.rd)
                .take(MAX_LINE_BYTES as u64 + 1)
                .read_until(b'\n', &mut line)
                .ok()?;
            if n == 0 || (n > MAX_LINE_BYTES && !line.ends_with(b"\n")) {
                return None;
            }
            if let Ok(f) = control::decode_line(&line) {
                return Some(f);
            }
        }
    }
}

/// One `exec_run` conversation on the control socket.
struct Session {
    writer: Arc<Mutex<UnixStream>>,
    conn: UnixStream,
    signaled: Arc<AtomicI32>,
}

impl Session {
    fn start(mut conn: UnixStream, req: &ControlRequest) -> io::Result<Session> {
        conn.write_all(&control::encode_line(req))?;
        Ok(Session {
            writer: Arc::new(Mutex::new(conn.try_clone()?)),
            conn,
            signaled: Arc::new(AtomicI32::new(0)),
        })
    }

    fn sender(&self) -> impl Fn(&ControlRequest) -> io::Result<()> + Send + Clone + 'static {
        let w = Arc::clone(&self.writer);
        move |m: &ControlRequest| w.lock().unwrap().write_all(&control::encode_line(m))
    }

    fn forward_stdin(&self, policy: StdinPolicy) {
        let send = self.sender();
        if policy == StdinPolicy::PipesOnly {
            match stdin_kind() {
                StdinKind::Stream => {}
                StdinKind::DevNull => {
                    let mut eof = ControlRequest::op(control::OP_STDIN);
                    eof.eof = true;
                    let _ = send(&eof);
                    return;
                }
                StdinKind::Other => return,
            }
        }
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let mut stdin = io::stdin().lock();
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) => {
                        let mut eof = ControlRequest::op(control::OP_STDIN);
                        eof.eof = true;
                        let _ = send(&eof);
                        return;
                    }
                    Ok(n) => {
                        let mut m = ControlRequest::op(control::OP_STDIN);
                        m.data = buf[..n].to_vec();
                        if send(&m).is_err() {
                            return;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => return,
                }
            }
        });
    }

    /// SIGINT/SIGTERM are forwarded as in-band `signal` controls (a repeat, SIGHUP, or the grace
    /// timeout drops the connection instead); SIGWINCH is relayed as `resize` for `winch_fd`.
    fn watch_signals(
        &self,
        sigs: &[i32],
        winch_fd: Option<RawFd>,
    ) -> Option<signal_hook::iterator::Handle> {
        let mut signals = Signals::new(sigs).ok()?;
        let handle = signals.handle();
        let send = self.sender();
        let conn = self.conn.try_clone().ok()?;
        let signaled = Arc::clone(&self.signaled);
        std::thread::spawn(move || {
            for sig in signals.forever() {
                if sig == SIGWINCH {
                    if let Some((rows, cols)) = winch_fd.and_then(term::winsize) {
                        let mut m = ControlRequest::op(control::OP_RESIZE);
                        m.rows = rows;
                        m.cols = cols;
                        let _ = send(&m);
                    }
                    continue;
                }
                let first = signaled
                    .compare_exchange(0, sig, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok();
                if !first || sig == SIGHUP {
                    let _ = conn.shutdown(Shutdown::Both);
                    continue;
                }
                let mut m = ControlRequest::op(control::OP_SIGNAL);
                m.signal = if sig == SIGINT { "SIGINT" } else { "SIGTERM" }.into();
                if send(&m).is_err() {
                    let _ = conn.shutdown(Shutdown::Both);
                    continue;
                }
                if let Ok(c) = conn.try_clone() {
                    std::thread::spawn(move || {
                        std::thread::sleep(SIGNAL_GRACE);
                        let _ = c.shutdown(Shutdown::Both);
                    });
                }
            }
        });
        Some(handle)
    }

    /// Streams frames to `on_frame` until it requests an exit; `None` if the connection ended.
    fn pump(&self, mut on_frame: impl FnMut(ControlStreamFrame) -> Flow) -> Option<i32> {
        let mut rd = FrameReader::new(self.conn.try_clone().ok()?);
        while let Some(f) = rd.next_frame() {
            if let Flow::Exit(code) = on_frame(f) {
                if code == 128 + libc::SIGPIPE {
                    let _ = self.conn.shutdown(Shutdown::Both);
                }
                return Some(code);
            }
        }
        None
    }

    /// A command killed by our forwarded signal reports like bash: 128+signal.
    fn adjust_exit(&self, code: i32) -> i32 {
        let sig = self.signaled.load(Ordering::SeqCst);
        if sig != 0 && code < 0 {
            128 + sig
        } else {
            code
        }
    }

    fn lost(&self, eol: &str) -> i32 {
        let sig = self.signaled.load(Ordering::SeqCst);
        if sig != 0 {
            return 128 + sig;
        }
        eprint!("fusebox: connection to controller lost before command exit{eol}");
        125
    }
}

enum StdinKind {
    Stream,
    DevNull,
    Other,
}

fn stdin_kind() -> StdinKind {
    // SAFETY: fstat writes into a stat struct owned by this frame.
    let st = unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(0, &mut st) != 0 {
            return StdinKind::Other;
        }
        st
    };
    match st.st_mode & libc::S_IFMT {
        libc::S_IFIFO | libc::S_IFREG => StdinKind::Stream,
        libc::S_IFCHR if st.st_rdev == libc::makedev(1, 3) => StdinKind::DevNull,
        _ => StdinKind::Other,
    }
}
