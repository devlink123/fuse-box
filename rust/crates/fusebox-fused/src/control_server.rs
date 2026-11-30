//! `ctrl.sock` server for proxy-bash (wire-compatible with Go `Controller.handleControlConn`).

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fusebox_protocol::control::{self, ControlRequest, ControlStreamFrame};
use fusebox_protocol::{
    method, AuditReportNotification, Errno, ExecListResponse, ExecOutputNotification,
    ExecResizeRequest, ExecSignalRequest, ExecStartRequest, ExecStartResponse, ExecStatusRequest,
    ExecStatusResponse, ExecStdinRequest, HostMetrics, ProcessInfo, RpcError,
};
use fusebox_transport::Client;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::controller::{Controller, ExecEvent};

const STATUS_POLL_EVERY: Duration = Duration::from_millis(250);
/// After `exec.status` reports an exit, wait this long for the `exec.exit` notification (and the
/// output frames queued before it) before synthesizing the exit from the status reply.
const EXIT_NOTIFICATION_GRACE: Duration = Duration::from_millis(300);

pub(crate) fn start(ctrl: Arc<Controller>, sock: &Path) -> io::Result<JoinHandle<()>> {
    let _ = std::fs::remove_file(sock);
    if let Some(parent) = sock.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let ln = UnixListener::bind(sock)?;
    let _ = std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o666));
    Ok(tokio::spawn(async move {
        while let Ok((stream, _)) = ln.accept().await {
            tokio::spawn(handle_conn(Arc::clone(&ctrl), stream));
        }
    }))
}

struct FrameWriter(OwnedWriteHalf);

impl FrameWriter {
    async fn send(&mut self, frame: &ControlStreamFrame) {
        let _ = self.0.write_all(&control::encode_line(frame)).await;
    }

    async fn send_err(&mut self, err: &RpcError) {
        self.send(&ControlStreamFrame::error(&err.errno, err.message.clone()))
            .await;
    }
}

async fn read_line(rd: &mut BufReader<OwnedReadHalf>) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    let n = (&mut *rd)
        .take(control::MAX_LINE_BYTES as u64)
        .read_until(b'\n', &mut buf)
        .await
        .ok()?;
    (n > 0).then_some(buf)
}

async fn handle_conn(ctrl: Arc<Controller>, stream: UnixStream) {
    let (rd, wr) = stream.into_split();
    let mut rd = BufReader::new(rd);
    let mut out = FrameWriter(wr);
    let Some(line) = read_line(&mut rd).await else {
        return;
    };
    let req: ControlRequest = match control::decode_line(&line) {
        Ok(r) => r,
        Err(e) => {
            out.send(&ControlStreamFrame::error(
                Errno::Inval.as_str(),
                e.to_string(),
            ))
            .await;
            return;
        }
    };

    match req.op.as_str() {
        control::OP_SYS_SNAPSHOT => sys_snapshot(&ctrl, &mut out).await,
        control::OP_KILL_VPID => kill_vpid(&ctrl, &req, &mut out).await,
        control::OP_BATCH_STAT => match ctrl.prefetch_batch_stat(&req.paths).await {
            Ok(_) => out.send(&ControlStreamFrame::kind(control::KIND_OK)).await,
            Err(e) => out.send_err(&e).await,
        },
        control::OP_EXEC_RUN => run_exec(&ctrl, req, rd, &mut out).await,
        control::OP_EXEC_RESIZE => {
            match resize(ctrl.client(), &req.exec_id, req.rows, req.cols).await {
                Ok(()) => out.send(&ControlStreamFrame::kind(control::KIND_OK)).await,
                Err(e) => out.send_err(&e).await,
            }
        }
        control::OP_AUDIT_REPORT => forward_audit_report(&ctrl, &req, &mut out).await,
        control::OP_VPROC_READ => vproc_read(&ctrl, &req, &mut out).await,
        control::OP_SET_VENUE_CONFIG => {
            if let Some(cfg) = req.venue_config {
                ctrl.set_venue_config(cfg);
                out.send(&ControlStreamFrame::kind(control::KIND_OK)).await;
            } else {
                out.send(&ControlStreamFrame::error(
                    Errno::Inval.as_str(),
                    "venue_config is required",
                ))
                .await;
            }
        }
        _ => {
            out.send(&ControlStreamFrame::error(
                Errno::NotSup.as_str(),
                "unknown control op",
            ))
            .await
        }
    }
}

/// Fire-and-forget `exec.resize` notification (Go `Controller.ResizeExec`).
async fn resize(client: &Client, exec_id: &str, rows: u16, cols: u16) -> Result<(), RpcError> {
    if exec_id.is_empty() {
        return Err(RpcError::new(Errno::Inval, "exec_id required"));
    }
    let r = ExecResizeRequest {
        exec_id: exec_id.to_string(),
        rows,
        cols,
    };
    client.notify(method::EXEC_RESIZE, Some(&r)).await
}

fn audit_from_request(req: &ControlRequest) -> AuditReportNotification {
    AuditReportNotification {
        category: req.category.clone(),
        operation: req.operation.clone(),
        path: req.path.clone(),
        command: req.command.clone(),
        detail: req.detail.clone(),
        bytes: req.bytes,
        duration_ms: req.duration_ms,
        errno: req.errno.clone(),
    }
}

async fn forward_audit_report(ctrl: &Controller, req: &ControlRequest, out: &mut FrameWriter) {
    let report = audit_from_request(req);
    match ctrl.emit_audit_report(&report).await {
        Ok(()) => out.send(&ControlStreamFrame::kind(control::KIND_OK)).await,
        Err(e) => out.send_err(&e).await,
    }
}

fn guest_vproc_host_path(vproc_dir: &Path, guest_path: &str) -> Option<PathBuf> {
    let guest = guest_path.trim();
    if !(guest.starts_with("/proc/") || guest.starts_with("/sys/")) {
        return None;
    }
    Some(vproc_dir.join(guest.trim_start_matches('/')))
}

async fn vproc_read(ctrl: &Controller, req: &ControlRequest, out: &mut FrameWriter) {
    let Some(vproc_dir) = ctrl.vproc_dir() else {
        out.send_err(&RpcError::new(Errno::NotSup, "vproc overlay disabled"))
            .await;
        return;
    };
    let Some(host_path) = guest_vproc_host_path(vproc_dir, &req.path) else {
        out.send_err(&RpcError::new(Errno::Inval, "invalid vproc path"))
            .await;
        return;
    };
    let guest_path = req.path.clone();
    let started = Instant::now();
    let data = match tokio::task::spawn_blocking(move || std::fs::read(host_path)).await {
        Ok(Ok(data)) => data,
        Ok(Err(e)) => {
            out.send_err(&RpcError::new(Errno::Io, e.to_string())).await;
            return;
        }
        Err(e) => {
            out.send_err(&RpcError::new(Errno::Io, e.to_string())).await;
            return;
        }
    };
    let report = AuditReportNotification {
        category: "sys".into(),
        operation: "sys.vproc_read".into(),
        path: guest_path,
        detail: "exit=0".into(),
        bytes: data.len() as i64,
        duration_ms: started.elapsed().as_millis() as i64,
        ..Default::default()
    };
    if let Err(e) = ctrl.emit_audit_report(&report).await {
        out.send_err(&e).await;
        return;
    }
    let mut frame = ControlStreamFrame::kind(control::KIND_OK);
    frame.data = data;
    out.send(&frame).await;
}

async fn sys_snapshot(ctrl: &Controller, out: &mut FrameWriter) {
    let client = ctrl.client();
    let metrics = match client
        .call::<(), HostMetrics>("", method::SYS_INFO, None)
        .await
    {
        Ok(m) => {
            ctrl.set_host_metrics(m.clone());
            m
        }
        Err(_) => ctrl.host_metrics(),
    };
    let active = match client
        .call::<(), ExecListResponse>("", method::EXEC_LIST, None)
        .await
    {
        Ok(r) => ctrl.pids().sync_from_host(&r.processes),
        Err(_) => ctrl.pids().active_entries(),
    };
    ctrl.refresh_vproc();
    let mut snap = ctrl.snapshot(metrics);
    snap.processes = active;
    let mut f = ControlStreamFrame::kind(control::KIND_SNAPSHOT);
    f.snapshot = Some(snap);
    out.send(&f).await;
}

async fn kill_vpid(ctrl: &Controller, req: &ControlRequest, out: &mut FrameWriter) {
    let mut ent = ctrl.pids().lookup_vpid(req.vpid);
    if !ent.as_ref().is_some_and(|e| e.running) {
        // The process may have been started from another proxy-bash in the same session.
        if let Ok(r) = ctrl
            .client()
            .call::<(), ExecListResponse>("", method::EXEC_LIST, None)
            .await
        {
            ctrl.pids().sync_from_host(&r.processes);
            ent = ctrl.pids().lookup_vpid(req.vpid);
        }
    }
    let Some(ent) = ent else {
        out.send(&ControlStreamFrame::error(
            Errno::NoEnt.as_str(),
            format!("kill: ({}) - No such process", req.vpid),
        ))
        .await;
        return;
    };
    let signal = if req.signal.is_empty() {
        "SIGTERM".to_string()
    } else {
        req.signal.clone()
    };
    let sig = ExecSignalRequest {
        exec_id: ent.exec_id.clone(),
        signal,
        tree: true,
    };
    match ctrl
        .client()
        .call::<_, serde_json::Value>("", method::EXEC_SIGNAL, Some(&sig))
        .await
    {
        Ok(_) => {
            ctrl.pids().mark_exited(&ent.exec_id);
            out.send(&ControlStreamFrame::kind(control::KIND_OK)).await;
        }
        Err(e) => out.send_err(&e).await,
    }
}

/// Relays in-band controls in order, off the output path so keystroke RTTs never stall output
/// (Go `forwardControlInput`). Resolves `gone` when the client closes its side.
fn spawn_input_forwarder(
    client: Client,
    exec_id: String,
    mut rd: BufReader<OwnedReadHalf>,
) -> oneshot::Receiver<()> {
    let (gone_tx, gone_rx) = oneshot::channel();
    tokio::spawn(async move {
        while let Some(line) = read_line(&mut rd).await {
            let Ok(msg) = control::decode_line::<ControlRequest>(&line) else {
                continue;
            };
            match msg.op.as_str() {
                control::OP_STDIN => {
                    let r = ExecStdinRequest {
                        exec_id: exec_id.clone(),
                        data: msg.data,
                        eof: msg.eof,
                    };
                    let _ = client
                        .call::<_, serde_json::Value>("", method::EXEC_STDIN, Some(&r))
                        .await;
                }
                control::OP_RESIZE | control::OP_EXEC_RESIZE => {
                    let _ = resize(&client, &exec_id, msg.rows, msg.cols).await;
                }
                control::OP_SIGNAL => {
                    let signal = if msg.signal.is_empty() {
                        "SIGINT".to_string()
                    } else {
                        msg.signal
                    };
                    let r = ExecSignalRequest {
                        exec_id: exec_id.clone(),
                        signal,
                        tree: false,
                    };
                    let _ = client
                        .call::<_, serde_json::Value>("", method::EXEC_SIGNAL, Some(&r))
                        .await;
                }
                _ => {}
            }
        }
        let _ = gone_tx.send(());
    });
    gone_rx
}

struct Unsubscribe<'a>(&'a Controller, String);

impl Drop for Unsubscribe<'_> {
    fn drop(&mut self) {
        self.0.unsubscribe_exec(&self.1);
    }
}

fn output_frame(o: ExecOutputNotification) -> ControlStreamFrame {
    let kind = if o.stream == "stderr" {
        control::KIND_STDERR
    } else {
        control::KIND_STDOUT
    };
    let mut f = ControlStreamFrame::kind(kind);
    f.data = o.data;
    f
}

async fn run_exec(
    ctrl: &Controller,
    req: ControlRequest,
    rd: BufReader<OwnedReadHalf>,
    out: &mut FrameWriter,
) {
    let client = ctrl.client();
    let idem = if req.idempotency_key.is_empty() {
        format!("exec-idem-{}", uuid::Uuid::new_v4())
    } else {
        req.idempotency_key.clone()
    };
    let interactive = req.pty.is_some();
    let start = ExecStartRequest {
        command: req.command.clone(),
        argv: req.argv.clone(),
        cwd: req.cwd.clone(),
        env: req.env.clone(),
        shell: req.shell.clone(),
        timeout_ms: req.timeout_ms,
        pty: req.pty.clone(),
    };
    let resp: ExecStartResponse = match client.call(&idem, method::EXEC_START, Some(&start)).await {
        Ok(r) => r,
        Err(e) => return out.send_err(&e).await,
    };
    let exec_id = resp.exec_id.clone();
    let mut events = ctrl.subscribe_exec(&exec_id);
    let _unsub = Unsubscribe(ctrl, exec_id.clone());

    let ent = ctrl.pids().register(&ProcessInfo {
        exec_id: exec_id.clone(),
        host_pid: resp.host_pid,
        command: req.command.clone(),
        cwd: req.cwd.clone(),
        started_at_ns: resp.started_at_ns,
        running: !resp.already_done,
    });
    ctrl.refresh_vproc();
    let exit_frame = |code: i32| {
        let mut f = ControlStreamFrame::kind(control::KIND_EXIT);
        f.exit_code = code;
        f.vpid = ent.vpid;
        f
    };
    if resp.already_done {
        return out.send(&exit_frame(resp.exit_code)).await;
    }
    if interactive {
        let mut f = ControlStreamFrame::kind(control::KIND_STARTED);
        f.exec_id = exec_id.clone();
        f.pty = resp.pty;
        f.vpid = ent.vpid;
        out.send(&f).await;
    }

    let mut gone = spawn_input_forwarder(client.clone(), exec_id.clone(), rd);
    let now = tokio::time::Instant::now();
    let report_every = ctrl.cfg.report_timeout;
    let mut report = tokio::time::interval_at(now + report_every, report_every);
    let mut poll = tokio::time::interval_at(now + STATUS_POLL_EVERY, STATUS_POLL_EVERY);
    let mut status_exit: Option<(Instant, ExecStatusResponse)> = None;

    loop {
        tokio::select! {
            ev = events.recv() => match ev {
                Some(ExecEvent::Output(o)) => out.send(&output_frame(o)).await,
                Some(ExecEvent::Exit(x)) => {
                    while let Ok(ExecEvent::Output(o)) = events.try_recv() {
                        out.send(&output_frame(o)).await;
                    }
                    return out.send(&exit_frame(x.exit_code)).await;
                }
                None => return,
            },
            _ = poll.tick() => {
                // Reconcile via exec.status in case exec.exit was lost across a reconnect.
                if let Some((seen_at, st)) = &status_exit {
                    if seen_at.elapsed() >= EXIT_NOTIFICATION_GRACE {
                        while let Ok(ExecEvent::Output(o)) = events.try_recv() {
                            out.send(&output_frame(o)).await;
                        }
                        ctrl.pids().mark_exited(&exec_id);
                        if !st.cwd.is_empty() {
                            ctrl.cache().invalidate_subtree(&st.cwd);
                        }
                        return out.send(&exit_frame(st.exit_code)).await;
                    }
                    continue;
                }
                let sreq = ExecStatusRequest { exec_id: exec_id.clone(), idempotency_key: idem.clone() };
                if let Ok(st) = client.call::<_, ExecStatusResponse>("", method::EXEC_STATUS, Some(&sreq)).await {
                    if st.found && !st.running {
                        status_exit = Some((Instant::now(), st));
                    }
                }
            },
            _ = report.tick() => {
                // Interactive sessions are expected to run long; a notice would corrupt the TUI.
                if interactive {
                    continue;
                }
                let mut f = ControlStreamFrame::kind(control::KIND_TIMEOUT_NOTICE);
                f.vpid = ent.vpid;
                f.message = format!(
                    "[fusebox: command still running on host (vPID {}); interrupt to cancel entire process tree]\n",
                    ent.vpid
                );
                out.send(&f).await;
            },
            _ = &mut gone => {
                // Caller went away (Ctrl-C / SIGTERM in proxy-bash): kill the whole host process tree.
                let r = ExecSignalRequest { exec_id: exec_id.clone(), signal: "SIGKILL".into(), tree: true };
                let _ = tokio::time::timeout(
                    Duration::from_secs(3),
                    client.call::<_, serde_json::Value>("", method::EXEC_SIGNAL, Some(&r)),
                )
                .await;
                ctrl.pids().mark_exited(&exec_id);
                return;
            },
        }
    }
}
