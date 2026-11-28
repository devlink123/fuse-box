use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use fusebox_protocol::{
    method, Envelope, NetCloseNotification, NetDataNotification, NetOpenRequest, NetOpenResponse,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;

use crate::Client;

struct Stream {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    closed_by_host: Arc<Notify>,
}

struct Inner {
    client: Client,
    next_id: AtomicU64,
    streams: Mutex<HashMap<String, Stream>>,
    listeners: Mutex<Vec<JoinHandle<()>>>,
}

/// Binds local TCP ports and relays each accepted connection over the tunnel
/// (Go `transport.PortForwarder`).
#[derive(Clone)]
pub struct PortForwarder {
    inner: Arc<Inner>,
}

impl PortForwarder {
    pub fn new(client: Client) -> PortForwarder {
        PortForwarder {
            inner: Arc::new(Inner {
                client,
                next_id: AtomicU64::new(0),
                streams: Mutex::new(HashMap::new()),
                listeners: Mutex::new(Vec::new()),
            }),
        }
    }

    pub async fn bind(
        &self,
        listen_addr: &str,
        remote_host: &str,
        remote_port: u16,
    ) -> io::Result<SocketAddr> {
        let ln = TcpListener::bind(listen_addr).await?;
        self.serve_listener(ln, remote_host, remote_port)
    }

    /// Attaches an already-bound listener (e.g. one created inside a sandbox netns).
    pub fn serve_listener(
        &self,
        ln: TcpListener,
        remote_host: &str,
        remote_port: u16,
    ) -> io::Result<SocketAddr> {
        let addr = ln.local_addr()?;
        let inner = Arc::clone(&self.inner);
        let host = remote_host.to_string();
        let task = tokio::spawn(async move {
            while let Ok((conn, _)) = ln.accept().await {
                tokio::spawn(Inner::serve_conn(
                    Arc::clone(&inner),
                    conn,
                    host.clone(),
                    remote_port,
                ));
            }
        });
        self.inner.listeners.lock().unwrap().push(task);
        Ok(addr)
    }

    /// Routes `net.data` / `net.close` frames; returns `true` if the frame was consumed.
    pub fn handle_notification(&self, env: &Envelope) -> bool {
        match env.method.as_str() {
            method::NET_DATA => {
                if let Ok(msg) = env.params_as::<NetDataNotification>() {
                    let streams = self.inner.streams.lock().unwrap();
                    if let Some(s) = streams.get(&msg.stream_id) {
                        if !msg.data.is_empty() {
                            let _ = s.tx.send(msg.data);
                        }
                    }
                }
                true
            }
            method::NET_CLOSE => {
                if let Ok(msg) = env.params_as::<NetCloseNotification>() {
                    let removed = self.inner.streams.lock().unwrap().remove(&msg.stream_id);
                    if let Some(s) = removed {
                        s.closed_by_host.notify_one();
                    }
                }
                true
            }
            _ => false,
        }
    }

    pub fn active_streams(&self) -> usize {
        self.inner.streams.lock().unwrap().len()
    }

    pub fn close(&self) {
        for task in self.inner.listeners.lock().unwrap().drain(..) {
            task.abort();
        }
        let streams: Vec<_> = self.inner.streams.lock().unwrap().drain().collect();
        for (_, s) in streams {
            s.closed_by_host.notify_one();
        }
    }
}

impl Inner {
    async fn serve_conn(this: Arc<Inner>, conn: TcpStream, remote_host: String, remote_port: u16) {
        let stream_id = format!("tcp-{}", this.next_id.fetch_add(1, Ordering::Relaxed) + 1);
        let (mut rd, mut wr) = conn.into_split();
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let closed_by_host = Arc::new(Notify::new());
        // Register before net.open so early host->guest bytes are never dropped.
        this.streams.lock().unwrap().insert(
            stream_id.clone(),
            Stream {
                tx,
                closed_by_host: Arc::clone(&closed_by_host),
            },
        );
        tokio::spawn(async move {
            while let Some(chunk) = rx.recv().await {
                if wr.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            let _ = wr.shutdown().await;
        });

        let open = NetOpenRequest {
            stream_id: stream_id.clone(),
            host: remote_host,
            port: i64::from(remote_port),
        };
        if this
            .client
            .call::<_, NetOpenResponse>("", method::NET_OPEN, Some(&open))
            .await
            .is_err()
        {
            this.streams.lock().unwrap().remove(&stream_id);
            return;
        }

        let mut buf = vec![0u8; 32 * 1024];
        let err_msg = loop {
            let n = tokio::select! {
                r = rd.read(&mut buf) => r,
                _ = closed_by_host.notified() => return,
            };
            match n {
                Ok(0) => break String::new(),
                Ok(n) => {
                    let data = NetDataNotification {
                        stream_id: stream_id.clone(),
                        data: buf[..n].to_vec(),
                    };
                    let _ = this.client.notify(method::NET_DATA, Some(&data)).await;
                }
                Err(e) => break e.to_string(),
            }
        };
        this.streams.lock().unwrap().remove(&stream_id);
        let close = NetCloseNotification {
            stream_id,
            error: err_msg,
        };
        let _ = this.client.notify(method::NET_CLOSE, Some(&close)).await;
    }
}
