use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use fusebox_protocol::{method, Errno, RpcError};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::runtime::Handle;
use tokio::sync::watch;

use crate::peer::{NotificationHandler, Peer, PeerOptions};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Disconnected,
    Connected,
    Reconnecting,
    Expired,
}

impl std::fmt::Display for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            State::Connected => "connected",
            State::Reconnecting => "reconnecting",
            State::Expired => "expired",
            State::Disconnected => "disconnected",
        })
    }
}

/// Hook run on every fresh connection before it is published to callers (performs
/// `session.open`). The flag is `true` for reconnects.
pub type OnConnect = Arc<
    dyn Fn(Arc<Peer>, bool) -> Pin<Box<dyn Future<Output = Result<(), RpcError>> + Send>>
        + Send
        + Sync,
>;

/// Called once the reconnect budget is exhausted and the mount is declared expired.
pub type OnExpire = Arc<dyn Fn(RpcError) + Send + Sync>;

#[derive(Clone)]
pub struct ClientConfig {
    pub url: String,
    pub auth_token: String,
    pub session_id: String,
    pub max_in_flight: usize,
    pub simulated_rtt: Duration,
    /// Wait before each reconnect attempt; Go default `[0s, 1s, 3s]`.
    pub retry_backoffs: Vec<Duration>,
    pub dial_timeout: Duration,
    pub notification_handler: Option<NotificationHandler>,
    pub on_connect: Option<OnConnect>,
    pub on_expire: Option<OnExpire>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        ClientConfig {
            url: String::new(),
            auth_token: String::new(),
            session_id: String::new(),
            max_in_flight: 256,
            simulated_rtt: Duration::ZERO,
            retry_backoffs: default_backoffs(),
            dial_timeout: Duration::from_secs(10),
            notification_handler: None,
            on_connect: None,
            on_expire: None,
        }
    }
}

fn default_backoffs() -> Vec<Duration> {
    vec![
        Duration::ZERO,
        Duration::from_secs(1),
        Duration::from_secs(3),
    ]
}

struct Inner {
    cfg: ClientConfig,
    state_tx: watch::Sender<State>,
    peer: Mutex<Option<Arc<Peer>>>,
    closed: AtomicBool,
    reconnecting: AtomicBool,
    serial: AtomicU64,
    runtime: OnceLock<Handle>,
}

/// Persistent tunnel client with bounded reconnect and fast-fail expiry (Go `transport.Client`).
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

impl Client {
    pub fn new(mut cfg: ClientConfig) -> Client {
        if cfg.retry_backoffs.is_empty() {
            cfg.retry_backoffs = default_backoffs();
        }
        if cfg.dial_timeout.is_zero() {
            cfg.dial_timeout = Duration::from_secs(10);
        }
        if cfg.max_in_flight == 0 {
            cfg.max_in_flight = 256;
        }
        let (state_tx, _) = watch::channel(State::Disconnected);
        Client {
            inner: Arc::new(Inner {
                cfg,
                state_tx,
                peer: Mutex::new(None),
                closed: AtomicBool::new(false),
                reconnecting: AtomicBool::new(false),
                serial: AtomicU64::new(0),
                runtime: OnceLock::new(),
            }),
        }
    }

    pub fn session_id(&self) -> &str {
        &self.inner.cfg.session_id
    }

    pub fn state(&self) -> State {
        *self.inner.state_tx.borrow()
    }

    /// Subscribe to connection state transitions.
    pub fn watch_state(&self) -> watch::Receiver<State> {
        self.inner.state_tx.subscribe()
    }

    /// Dials the tunnel and runs the `on_connect` hook once.
    pub async fn connect(&self) -> Result<(), RpcError> {
        let _ = self.inner.runtime.set(Handle::current());
        let peer = Inner::dial_once(&self.inner).await?;
        if let Some(hook) = &self.inner.cfg.on_connect {
            if let Err(e) = hook(Arc::clone(&peer), false).await {
                peer.close();
                return Err(e);
            }
        }
        *self.inner.peer.lock().unwrap() = Some(peer);
        self.inner.state_tx.send_replace(State::Connected);
        Ok(())
    }

    /// Current live peer (waits out an in-progress reconnect).
    pub async fn peer(&self) -> Result<Arc<Peer>, RpcError> {
        let mut rx = self.inner.state_tx.subscribe();
        loop {
            if self.inner.closed.load(Ordering::SeqCst) {
                return Err(RpcError::new(Errno::NotConn, "client closed"));
            }
            let st = *rx.borrow_and_update();
            if st != State::Reconnecting {
                break;
            }
            if rx.changed().await.is_err() {
                return Err(RpcError::new(Errno::NotConn, "client closed"));
            }
        }
        if self.inner.closed.load(Ordering::SeqCst) {
            return Err(RpcError::new(Errno::NotConn, "client closed"));
        }
        let peer = self.inner.peer.lock().unwrap().clone();
        match (self.state(), peer) {
            (State::Connected, Some(p)) => Ok(p),
            _ => Err(RpcError::new(
                Errno::NotConn,
                "host agent disconnected (mount expired)",
            )),
        }
    }

    /// RPC with transparent retry across reconnects when the call carries an idempotency key or
    /// is read-only (Go `Client.Call`).
    pub async fn call<P, R>(
        &self,
        idempotency_key: &str,
        method: &str,
        params: Option<&P>,
    ) -> Result<R, RpcError>
    where
        P: Serialize + ?Sized,
        R: DeserializeOwned + Default,
    {
        let can_retry = !idempotency_key.is_empty() || method::is_read_only(method);
        let attempts = if can_retry {
            self.inner.cfg.retry_backoffs.len() + 1
        } else {
            1
        };
        let mut last_err = RpcError::new(Errno::NotConn, "tunnel closed");
        for _ in 0..attempts {
            let peer = self.peer().await?;
            match peer
                .call(self.session_id(), idempotency_key, method, params)
                .await
            {
                Ok(v) => return Ok(v),
                Err(e) => {
                    if !e.is(Errno::NotConn) || !can_retry {
                        return Err(e);
                    }
                    last_err = e;
                    // Give the close callback a moment to flip the state to Reconnecting.
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            }
        }
        Err(last_err)
    }

    pub async fn notify<P: Serialize + ?Sized>(
        &self,
        method: &str,
        params: Option<&P>,
    ) -> Result<(), RpcError> {
        let peer = self.peer().await?;
        peer.notify(self.session_id(), method, params).await
    }

    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::SeqCst);
        let peer = self.inner.peer.lock().unwrap().take();
        self.inner.state_tx.send_replace(State::Disconnected);
        if let Some(p) = peer {
            p.close();
        }
    }
}

impl Inner {
    async fn dial_once(this: &Arc<Inner>) -> Result<Arc<Peer>, RpcError> {
        let serial = this.serial.fetch_add(1, Ordering::SeqCst) + 1;
        let weak = Arc::downgrade(this);
        Peer::connect(PeerOptions {
            url: this.cfg.url.clone(),
            auth_token: this.cfg.auth_token.clone(),
            dial_timeout: this.cfg.dial_timeout,
            max_in_flight: this.cfg.max_in_flight,
            simulated_rtt: this.cfg.simulated_rtt,
            notification_handler: this.cfg.notification_handler.clone(),
            on_close: Some(Box::new(move |reason| {
                if let Some(inner) = weak.upgrade() {
                    Inner::on_peer_closed(&inner, serial, reason);
                }
            })),
            serial,
        })
        .await
    }

    fn on_peer_closed(this: &Arc<Inner>, serial: u64, reason: String) {
        if this.closed.load(Ordering::SeqCst) {
            return;
        }
        let is_current = this
            .peer
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|p| p.serial() == serial);
        if !is_current || this.reconnecting.swap(true, Ordering::SeqCst) {
            return;
        }
        this.state_tx.send_replace(State::Reconnecting);
        let inner = Arc::clone(this);
        let fut = Inner::reconnect_loop(inner, reason);
        match this
            .runtime
            .get()
            .cloned()
            .or_else(|| Handle::try_current().ok())
        {
            Some(h) => {
                h.spawn(fut);
            }
            None => {
                this.reconnecting.store(false, Ordering::SeqCst);
                this.state_tx.send_replace(State::Expired);
            }
        }
    }

    async fn reconnect_loop(this: Arc<Inner>, reason: String) {
        let mut last_err = RpcError::new(Errno::NotConn, reason);
        for wait in this.cfg.retry_backoffs.clone() {
            if this.closed.load(Ordering::SeqCst) {
                return;
            }
            if !wait.is_zero() {
                tokio::time::sleep(wait).await;
            }
            let peer = match Inner::dial_once(&this).await {
                Ok(p) => p,
                Err(e) => {
                    last_err = e;
                    continue;
                }
            };
            if let Some(hook) = &this.cfg.on_connect {
                match tokio::time::timeout(this.cfg.dial_timeout, hook(Arc::clone(&peer), true))
                    .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        peer.close();
                        last_err = e;
                        continue;
                    }
                    Err(_) => {
                        peer.close();
                        last_err = RpcError::new(Errno::NotConn, "reconnect handshake timed out");
                        continue;
                    }
                }
            }
            if this.closed.load(Ordering::SeqCst) {
                peer.close();
                return;
            }
            *this.peer.lock().unwrap() = Some(peer);
            this.reconnecting.store(false, Ordering::SeqCst);
            this.state_tx.send_replace(State::Connected);
            return;
        }

        *this.peer.lock().unwrap() = None;
        this.reconnecting.store(false, Ordering::SeqCst);
        this.state_tx.send_replace(State::Expired);
        if let Some(cb) = &this.cfg.on_expire {
            cb(last_err);
        }
    }
}
