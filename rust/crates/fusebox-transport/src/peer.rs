use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fusebox_protocol::{method, CancelParams, Envelope, Errno, RpcError, SUBPROTOCOL};
use futures_util::{SinkExt, StreamExt};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::sync::{mpsc, oneshot, watch, Semaphore};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{header, HeaderValue, StatusCode};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

/// Processes server->client notification frames (`fs.watch_event`, `exec.output`, ...) in order.
/// Runs on a dedicated task, so it must not block for long.
pub type NotificationHandler = Arc<dyn Fn(Envelope) + Send + Sync>;

pub(crate) type CloseCallback = Box<dyn FnOnce(String) + Send>;

pub(crate) struct PeerOptions {
    pub url: String,
    pub auth_token: String,
    pub dial_timeout: Duration,
    pub max_in_flight: usize,
    pub simulated_rtt: Duration,
    pub notification_handler: Option<NotificationHandler>,
    pub on_close: Option<CloseCallback>,
    pub serial: u64,
}

struct Pending {
    closed: bool,
    calls: HashMap<String, oneshot::Sender<Envelope>>,
}

/// A single multiplexed JSON-RPC 2.0 WebSocket connection (Go `transport.Peer`).
pub struct Peer {
    serial: u64,
    out_tx: mpsc::UnboundedSender<Message>,
    pending: Mutex<Pending>,
    next_id: AtomicU64,
    in_flight: Semaphore,
    done_tx: watch::Sender<bool>,
    close_err: Mutex<Option<String>>,
    on_close: Mutex<Option<CloseCallback>>,
    simulated_rtt: Duration,
}

fn not_conn(msg: impl Into<String>) -> RpcError {
    RpcError::new(Errno::NotConn, msg)
}

impl Peer {
    pub(crate) async fn connect(opts: PeerOptions) -> Result<Arc<Peer>, RpcError> {
        let mut req = opts.url.as_str().into_client_request().map_err(|e| {
            RpcError::new(
                Errno::Inval,
                format!("invalid tunnel url {}: {e}", opts.url),
            )
        })?;
        let headers = req.headers_mut();
        headers.insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static(SUBPROTOCOL),
        );
        if !opts.auth_token.is_empty() {
            let v = HeaderValue::from_str(&format!("Bearer {}", opts.auth_token))
                .map_err(|e| RpcError::new(Errno::Inval, format!("invalid token: {e}")))?;
            headers.insert(header::AUTHORIZATION, v);
        }

        let dial = tokio_tungstenite::connect_async(req);
        let (ws, _resp) = match tokio::time::timeout(opts.dial_timeout, dial).await {
            Err(_) => {
                return Err(not_conn(format!(
                    "dial {}: timeout after {:?}",
                    opts.url, opts.dial_timeout
                )))
            }
            Ok(Err(WsError::Http(resp))) if resp.status() == StatusCode::UNAUTHORIZED => {
                return Err(RpcError::new(
                    Errno::Acces,
                    "tunnel authentication rejected",
                ))
            }
            Ok(Err(e)) => return Err(not_conn(format!("dial {}: {e}", opts.url))),
            Ok(Ok(v)) => v,
        };

        let (mut sink, mut stream) = ws.split();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Message>();
        let (done_tx, _) = watch::channel(false);
        let peer = Arc::new(Peer {
            serial: opts.serial,
            out_tx,
            pending: Mutex::new(Pending {
                closed: false,
                calls: HashMap::new(),
            }),
            next_id: AtomicU64::new(0),
            in_flight: Semaphore::new(opts.max_in_flight.max(1)),
            done_tx,
            close_err: Mutex::new(None),
            on_close: Mutex::new(opts.on_close),
            simulated_rtt: opts.simulated_rtt,
        });

        // Writer: serializes all outgoing frames onto the socket.
        let weak = Arc::downgrade(&peer);
        tokio::spawn(async move {
            while let Some(msg) = out_rx.recv().await {
                let is_close = matches!(msg, Message::Close(_));
                if let Err(e) = sink.send(msg).await {
                    if let Some(p) = weak.upgrade() {
                        p.shutdown(e.to_string());
                    }
                    break;
                }
                if is_close {
                    break;
                }
            }
            let _ = sink.close().await;
        });

        // Ordered notification dispatch (Go `notifLoop`).
        let notif_tx = opts.notification_handler.map(|handler| {
            let (tx, mut rx) = mpsc::unbounded_channel::<Envelope>();
            tokio::spawn(async move {
                while let Some(env) = rx.recv().await {
                    handler(env);
                }
            });
            tx
        });

        // Reader: routes responses to pending calls and notifications to the dispatcher.
        let reader_peer = Arc::clone(&peer);
        tokio::spawn(async move {
            let peer = reader_peer;
            let mut done_rx = peer.done_tx.subscribe();
            let reason = loop {
                let next = tokio::select! {
                    m = stream.next() => m,
                    _ = done_rx.wait_for(|d| *d) => break "connection closed".to_string(),
                };
                let msg = match next {
                    None => break "connection closed by peer".to_string(),
                    Some(Err(e)) => break e.to_string(),
                    Some(Ok(m)) => m,
                };
                let bytes = match msg {
                    Message::Text(t) => t.into_bytes(),
                    Message::Binary(b) => b,
                    Message::Close(frame) => {
                        break match frame {
                            Some(f) => format!("websocket closed: {} {}", f.code, f.reason),
                            None => "websocket closed".to_string(),
                        }
                    }
                    _ => continue,
                };
                if !peer.simulated_rtt.is_zero() {
                    tokio::time::sleep(peer.simulated_rtt / 2).await;
                }
                let Ok(env) = serde_json::from_slice::<Envelope>(&bytes) else {
                    continue;
                };
                peer.dispatch(env, notif_tx.as_ref());
            };
            peer.shutdown(reason);
        });

        Ok(peer)
    }

    fn dispatch(&self, env: Envelope, notif_tx: Option<&mpsc::UnboundedSender<Envelope>>) {
        if env.is_response() {
            let tx = self.pending.lock().unwrap().calls.remove(&env.id);
            if let Some(tx) = tx {
                let _ = tx.send(env);
            }
            return;
        }
        if env.method == method::CANCEL {
            // The guest never serves long-running requests, so there is nothing to abort.
            return;
        }
        if env.id.is_empty() {
            if let Some(tx) = notif_tx {
                let _ = tx.send(env);
            }
            return;
        }
        let resp = Envelope::response_err(
            env.id,
            RpcError::new(Errno::NotSup, "no handler registered"),
        );
        self.send_now(&resp);
    }

    pub fn serial(&self) -> u64 {
        self.serial
    }

    pub fn is_closed(&self) -> bool {
        *self.done_tx.borrow()
    }

    /// Resolves once the connection has shut down.
    pub async fn done(&self) {
        let mut rx = self.done_tx.subscribe();
        let _ = rx.wait_for(|d| *d).await;
    }

    pub fn close_error(&self) -> Option<String> {
        self.close_err.lock().unwrap().clone()
    }

    pub fn close(&self) {
        self.shutdown("connection closed".to_string());
    }

    fn shutdown(&self, reason: String) {
        let calls = {
            let mut p = self.pending.lock().unwrap();
            if p.closed {
                return;
            }
            p.closed = true;
            std::mem::take(&mut p.calls)
        };
        *self.close_err.lock().unwrap() = Some(reason.clone());
        for (id, tx) in calls {
            let _ = tx.send(Envelope::response_err(id, not_conn(reason.clone())));
        }
        let _ = self.out_tx.send(Message::Close(None));
        self.done_tx.send_replace(true);
        let cb = self.on_close.lock().unwrap().take();
        if let Some(cb) = cb {
            cb(reason);
        }
    }

    fn send_now(&self, env: &Envelope) -> bool {
        match serde_json::to_string(env) {
            Ok(s) => self.out_tx.send(Message::Text(s)).is_ok(),
            Err(_) => false,
        }
    }

    async fn send_envelope(&self, env: &Envelope) -> Result<(), RpcError> {
        if self.is_closed() {
            return Err(not_conn("tunnel closed"));
        }
        if !self.simulated_rtt.is_zero() {
            tokio::time::sleep(self.simulated_rtt / 2).await;
        }
        let raw = serde_json::to_string(env)
            .map_err(|e| RpcError::new(Errno::Inval, format!("marshal envelope: {e}")))?;
        self.out_tx
            .send(Message::Text(raw))
            .map_err(|_| not_conn("tunnel closed"))
    }

    /// Sends a fire-and-forget notification frame.
    pub async fn notify<P: Serialize + ?Sized>(
        &self,
        session_id: &str,
        method: &str,
        params: Option<&P>,
    ) -> Result<(), RpcError> {
        let env = Envelope::notification(method, session_id, params)
            .map_err(|e| RpcError::new(Errno::Inval, e.to_string()))?;
        self.send_envelope(&env).await
    }

    /// Executes one multiplexed RPC. Dropping the returned future before completion sends
    /// `rpc.cancel` for the request so the host aborts the work (Go context cancellation).
    pub async fn call<P, R>(
        &self,
        session_id: &str,
        idempotency_key: &str,
        method: &str,
        params: Option<&P>,
    ) -> Result<R, RpcError>
    where
        P: Serialize + ?Sized,
        R: DeserializeOwned + Default,
    {
        let _permit = tokio::select! {
            p = self.in_flight.acquire() => p.map_err(|_| not_conn("tunnel closed"))?,
            _ = self.done() => return Err(not_conn("tunnel closed")),
        };

        let id = format!("r-{}", self.next_id.fetch_add(1, Ordering::Relaxed) + 1);
        let env = Envelope::request(id.as_str(), method, session_id, idempotency_key, params)
            .map_err(|e| RpcError::new(Errno::Inval, e.to_string()))?;

        let (tx, rx) = oneshot::channel();
        {
            let mut p = self.pending.lock().unwrap();
            if p.closed {
                return Err(not_conn("tunnel closed"));
            }
            p.calls.insert(id.clone(), tx);
        }
        let mut guard = CallGuard {
            peer: self,
            id: &id,
            session_id,
            send_cancel: false,
            armed: true,
        };
        self.send_envelope(&env).await?;
        guard.send_cancel = true;

        let resp = rx.await.map_err(|_| not_conn("tunnel closed"))?;
        guard.armed = false;
        if let Some(err) = resp.error {
            return Err(err);
        }
        let mut resp = resp;
        resp.method = method.to_string();
        resp.result_as()
    }
}

struct CallGuard<'a> {
    peer: &'a Peer,
    id: &'a str,
    session_id: &'a str,
    send_cancel: bool,
    armed: bool,
}

impl Drop for CallGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let was_pending = self
            .peer
            .pending
            .lock()
            .unwrap()
            .calls
            .remove(self.id)
            .is_some();
        if was_pending && self.send_cancel {
            if let Ok(env) = Envelope::notification(
                method::CANCEL,
                self.session_id,
                Some(&CancelParams {
                    target_id: self.id.to_string(),
                }),
            ) {
                self.peer.send_now(&env);
            }
        }
    }
}
