//! Guest controller (Rust port of Go `internal/fusefs/controller.go`): owns the tunnel client,
//! layered cache, vPID table, synthetic `/proc` overlay, port forwarder and exec subscriptions.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use fusebox_protocol::control::SysSnapshotResult;
use fusebox_protocol::{
    method, AuditReportNotification, BatchStatRequest, BatchStatResponse, Capabilities, DirEntry,
    Envelope, Errno, ExecExitNotification, ExecOutputNotification, ExecVenueConfig, FileAttr,
    HostMetrics, ListDirRequest, ListDirResponse, RpcError, SessionCloseRequest,
    SessionOpenRequest, SessionOpenResponse, StatRequest, WatchEventBatch, VERSION,
};
use fusebox_transport::{Client, ClientConfig, PortForwarder, State};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::cache::{CacheConfig, LayeredCache};
use crate::pidmap::PidTable;
use crate::{log, vpath, vproc};

#[derive(Debug, Clone)]
pub struct ControllerConfig {
    pub server_url: String,
    pub auth_token: String,
    pub session_id: String,
    pub workspace_mount: String,
    pub control_sock: Option<PathBuf>,
    pub vproc_dir: Option<PathBuf>,
    /// Interval for "still running" notices to proxy-bash (Go default 30s).
    pub report_timeout: Duration,
    pub retry_backoffs: Vec<Duration>,
    pub simulated_rtt: Duration,
    pub cache: CacheConfig,
}

impl Default for ControllerConfig {
    fn default() -> Self {
        ControllerConfig {
            server_url: String::new(),
            auth_token: String::new(),
            session_id: String::new(),
            workspace_mount: "/workspace".into(),
            control_sock: None,
            vproc_dir: None,
            report_timeout: Duration::from_secs(30),
            retry_backoffs: Vec::new(),
            simulated_rtt: Duration::ZERO,
            cache: CacheConfig::default(),
        }
    }
}

/// Ordered per-exec event stream (outputs always precede the exit, as on the wire).
#[derive(Debug)]
pub(crate) enum ExecEvent {
    Output(ExecOutputNotification),
    Exit(ExecExitNotification),
}

#[derive(Default)]
struct Shared {
    caps: Capabilities,
    metrics: HostMetrics,
    venue_override: Option<ExecVenueConfig>,
    subs: HashMap<String, mpsc::UnboundedSender<ExecEvent>>,
    orphans: HashMap<String, Vec<ExecEvent>>,
}

pub struct Controller {
    pub(crate) cfg: ControllerConfig,
    client: Client,
    cache: LayeredCache,
    pids: PidTable,
    port_fwd: PortForwarder,
    shared: Mutex<Shared>,
    ctrl_task: Mutex<Option<JoinHandle<()>>>,
    closed: AtomicBool,
}

impl Controller {
    pub fn new(mut cfg: ControllerConfig) -> Arc<Controller> {
        if cfg.session_id.is_empty() {
            cfg.session_id = format!("sess-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        }
        if cfg.workspace_mount.is_empty() {
            cfg.workspace_mount = "/workspace".into();
        }
        if cfg.report_timeout.is_zero() {
            cfg.report_timeout = Duration::from_secs(30);
        }

        Arc::new_cyclic(|weak: &Weak<Controller>| {
            let w_notif = weak.clone();
            let w_conn = weak.clone();
            let w_exp = weak.clone();
            let client = Client::new(ClientConfig {
                url: cfg.server_url.clone(),
                auth_token: cfg.auth_token.clone(),
                session_id: cfg.session_id.clone(),
                simulated_rtt: cfg.simulated_rtt,
                retry_backoffs: cfg.retry_backoffs.clone(),
                notification_handler: Some(Arc::new(move |env| {
                    if let Some(c) = w_notif.upgrade() {
                        c.handle_notification(env);
                    }
                })),
                on_connect: Some(Arc::new(move |peer, is_reconnect| {
                    let w = w_conn.clone();
                    Box::pin(async move {
                        let Some(c) = w.upgrade() else {
                            return Err(RpcError::new(Errno::NotConn, "controller dropped"));
                        };
                        if is_reconnect {
                            // Never serve pre-disconnect state after a reconnect.
                            c.cache.invalidate_all();
                        }
                        let started = Instant::now();
                        let req = SessionOpenRequest {
                            session_id: c.cfg.session_id.clone(),
                            client_version: VERSION.to_string(),
                            workspace_mount: c.cfg.workspace_mount.clone(),
                        };
                        let resp: SessionOpenResponse = peer
                            .call(&c.cfg.session_id, "", method::SESSION_OPEN, Some(&req))
                            .await?;
                        c.cache.adapt_to_rtt(started.elapsed());
                        {
                            let mut s = c.shared.lock().unwrap();
                            s.caps = resp.capabilities;
                            s.metrics = resp.host_metrics;
                        }
                        if is_reconnect {
                            log!("tunnel re-established (session={})", c.cfg.session_id);
                        }
                        c.refresh_vproc();
                        Ok(())
                    })
                })),
                on_expire: Some(Arc::new(move |err| {
                    if let Some(c) = w_exp.upgrade() {
                        log!("host agent unreachable, mount expired: {err}");
                        c.cache.invalidate_all();
                    }
                })),
                ..Default::default()
            });
            let port_fwd = PortForwarder::new(client.clone());
            Controller {
                cache: LayeredCache::new(cfg.cache.clone()),
                cfg,
                client,
                pids: PidTable::default(),
                port_fwd,
                shared: Mutex::new(Shared::default()),
                ctrl_task: Mutex::new(None),
                closed: AtomicBool::new(false),
            }
        })
    }

    /// Connects, pre-warms the root listing and starts the control socket server.
    pub async fn connect(self: &Arc<Self>) -> Result<(), RpcError> {
        self.client.connect().await?;
        let _ = self.list_dir("/").await;
        if let Some(sock) = self.cfg.control_sock.clone() {
            match crate::control_server::start(Arc::clone(self), &sock) {
                Ok(task) => *self.ctrl_task.lock().unwrap() = Some(task),
                Err(e) => {
                    self.client.close();
                    return Err(RpcError::new(
                        Errno::from_io_error(&e),
                        format!("listen on control socket {}: {e}", sock.display()),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    pub fn cache(&self) -> &LayeredCache {
        &self.cache
    }

    pub fn pids(&self) -> &PidTable {
        &self.pids
    }

    pub fn port_forwarder(&self) -> &PortForwarder {
        &self.port_fwd
    }

    pub fn session_id(&self) -> &str {
        &self.cfg.session_id
    }

    pub fn workspace_mount(&self) -> &str {
        &self.cfg.workspace_mount
    }

    pub fn capabilities(&self) -> Capabilities {
        self.shared.lock().unwrap().caps.clone()
    }

    pub fn host_metrics(&self) -> HostMetrics {
        self.shared.lock().unwrap().metrics.clone()
    }

    pub(crate) fn set_host_metrics(&self, m: HostMetrics) {
        self.shared.lock().unwrap().metrics = m;
    }

    pub(crate) fn set_venue_config(&self, cfg: ExecVenueConfig) {
        self.shared.lock().unwrap().venue_override = Some(cfg);
    }

    pub(crate) fn venue_config(&self) -> Option<ExecVenueConfig> {
        let s = self.shared.lock().unwrap();
        s.venue_override
            .clone()
            .or_else(|| s.caps.exec_venue.clone())
    }

    pub fn is_expired(&self) -> bool {
        self.client.state() == State::Expired
    }

    pub async fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(task) = self.ctrl_task.lock().unwrap().take() {
            task.abort();
        }
        if let Some(sock) = &self.cfg.control_sock {
            let _ = std::fs::remove_file(sock);
        }
        self.port_fwd.close();
        let req = SessionCloseRequest {
            session_id: self.cfg.session_id.clone(),
        };
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            self.client
                .call::<_, serde_json::Value>("", method::SESSION_CLOSE, Some(&req)),
        )
        .await;
        self.client.close();
    }

    pub(crate) fn refresh_vproc(&self) {
        if let Some(dir) = &self.cfg.vproc_dir {
            let m = self.host_metrics();
            let _ = vproc::materialize_overlay(dir, &m, &self.pids);
        }
    }

    pub(crate) fn vproc_dir(&self) -> Option<&PathBuf> {
        self.cfg.vproc_dir.as_ref()
    }

    pub(crate) async fn emit_audit_report(
        &self,
        report: &AuditReportNotification,
    ) -> Result<(), RpcError> {
        self.client.notify(method::AUDIT_REPORT, Some(report)).await
    }

    fn handle_notification(&self, env: Envelope) {
        if self.port_fwd.handle_notification(&env) {
            return;
        }
        match env.method.as_str() {
            method::FS_WATCH_EVENT => {
                if let Ok(batch) = env.params_as::<WatchEventBatch>() {
                    for ev in batch.events {
                        self.cache.invalidate_path(&ev.path);
                    }
                }
            }
            method::EXEC_OUTPUT => {
                if let Ok(out) = env.params_as::<ExecOutputNotification>() {
                    let id = out.exec_id.clone();
                    self.route_exec_event(&id, ExecEvent::Output(out));
                }
            }
            method::EXEC_EXIT => {
                if let Ok(ex) = env.params_as::<ExecExitNotification>() {
                    self.pids.mark_exited(&ex.exec_id);
                    // Safety net: build scripts may have written anywhere under cwd.
                    if ex.cwd.is_empty() {
                        self.cache.invalidate_all();
                    } else {
                        self.cache.invalidate_subtree(&ex.cwd);
                    }
                    self.refresh_vproc();
                    let id = ex.exec_id.clone();
                    self.route_exec_event(&id, ExecEvent::Exit(ex));
                }
            }
            _ => {}
        }
    }

    fn route_exec_event(&self, exec_id: &str, ev: ExecEvent) {
        let mut s = self.shared.lock().unwrap();
        match s.subs.get(exec_id) {
            Some(tx) => {
                let _ = tx.send(ev);
            }
            None => s.orphans.entry(exec_id.to_string()).or_default().push(ev),
        }
    }

    /// Subscribes to an exec's events, replaying anything that raced ahead of `exec.start`'s reply.
    pub(crate) fn subscribe_exec(&self, exec_id: &str) -> mpsc::UnboundedReceiver<ExecEvent> {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut s = self.shared.lock().unwrap();
        for ev in s.orphans.remove(exec_id).unwrap_or_default() {
            let _ = tx.send(ev);
        }
        s.subs.insert(exec_id.to_string(), tx);
        rx
    }

    pub(crate) fn unsubscribe_exec(&self, exec_id: &str) {
        let mut s = self.shared.lock().unwrap();
        s.subs.remove(exec_id);
        s.orphans.remove(exec_id);
    }

    // --- Cached filesystem helpers shared by FUSE ops and batch prefetch. ---

    pub async fn stat(&self, p: &str) -> Result<FileAttr, RpcError> {
        let p = vpath::clean(p);
        if self.is_expired() {
            return Err(RpcError::new(Errno::NotConn, "mount expired"));
        }
        if self.cache.is_negative(&p) {
            return Err(RpcError::new(Errno::NoEnt, "cached ENOENT"));
        }
        if let Some(a) = self.cache.get_attr(&p) {
            return Ok(a);
        }
        let req = StatRequest { path: p.clone() };
        match self
            .client
            .call::<_, FileAttr>("", method::FS_STAT, Some(&req))
            .await
        {
            Ok(a) => {
                self.cache.put_attr(&p, a.clone());
                Ok(a)
            }
            Err(e) => {
                if e.is(Errno::NoEnt) {
                    self.cache.put_negative(&p);
                }
                Err(e)
            }
        }
    }

    pub async fn prefetch_batch_stat(
        &self,
        paths: &[String],
    ) -> Result<HashMap<String, Option<FileAttr>>, RpcError> {
        let mut out = HashMap::with_capacity(paths.len());
        let mut missing = Vec::new();
        for p in paths {
            let np = vpath::clean(p);
            if self.cache.is_negative(&np) {
                out.insert(np, None);
            } else if let Some(a) = self.cache.get_attr(&np) {
                out.insert(np, Some(a));
            } else {
                missing.push(np);
            }
        }
        if missing.is_empty() {
            return Ok(out);
        }
        let resp: BatchStatResponse = self
            .client
            .call(
                "",
                method::FS_BATCH_STAT,
                Some(&BatchStatRequest { paths: missing }),
            )
            .await?;
        for (k, v) in resp.entries {
            let nk = vpath::clean(&k);
            match &v {
                None => self.cache.put_negative(&nk),
                Some(a) => self.cache.put_attr(&nk, a.clone()),
            }
            out.insert(nk, v);
        }
        Ok(out)
    }

    pub async fn list_dir(&self, p: &str) -> Result<Vec<DirEntry>, RpcError> {
        let p = vpath::clean(p);
        if self.is_expired() {
            return Err(RpcError::new(Errno::NotConn, "mount expired"));
        }
        if let Some(entries) = self.cache.get_dir(&p) {
            return Ok(entries);
        }
        let mut all = Vec::new();
        let mut offset = 0;
        loop {
            let req = ListDirRequest {
                path: p.clone(),
                offset,
                limit: 512,
            };
            let resp: ListDirResponse = self
                .client
                .call("", method::FS_LIST_DIR, Some(&req))
                .await?;
            all.extend(resp.entries);
            if !resp.has_more || resp.next_offset <= offset {
                break;
            }
            offset = resp.next_offset;
        }
        self.cache.put_dir(&p, all.clone());
        Ok(all)
    }

    pub(crate) fn snapshot(&self, metrics: HostMetrics) -> SysSnapshotResult {
        SysSnapshotResult {
            session_id: self.cfg.session_id.clone(),
            workspace_mount: self.cfg.workspace_mount.clone(),
            capabilities: self.capabilities(),
            host_metrics: metrics,
            processes: Vec::new(),
            venue_config: self.venue_config(),
        }
    }
}
