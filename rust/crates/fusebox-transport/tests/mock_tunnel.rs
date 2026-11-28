//! Transport behaviour against an in-process mock tunnel: Bearer auth + `fusebox.v1`
//! subprotocol, multiplexing, notification dispatch, reconnect re-running `session.open` with
//! idempotent retry, and `rpc.cancel` for abandoned calls.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fusebox_protocol::{method, Envelope, Errno, RpcError, SessionOpenRequest, SUBPROTOCOL};
use fusebox_transport::{Client, ClientConfig, OnConnect, State};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::{HeaderValue, StatusCode};
use tokio_tungstenite::tungstenite::Message;

const TOKEN: &str = "test-secret";

#[derive(Default)]
struct Seen {
    session_opens: AtomicUsize,
    connections: AtomicUsize,
    dropped_once: AtomicUsize,
    methods: Mutex<Vec<String>>,
}

async fn mock_server(seen: Arc<Seen>) -> String {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = ln.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let check =
                    |req: &Request, mut resp: Response| -> Result<Response, ErrorResponse> {
                        let auth = req
                            .headers()
                            .get("authorization")
                            .and_then(|v| v.to_str().ok());
                        let proto = req
                            .headers()
                            .get("sec-websocket-protocol")
                            .and_then(|v| v.to_str().ok());
                        if auth != Some(&format!("Bearer {TOKEN}")) || proto != Some(SUBPROTOCOL) {
                            let mut err = ErrorResponse::new(Some("unauthorized".into()));
                            *err.status_mut() = StatusCode::UNAUTHORIZED;
                            return Err(err);
                        }
                        resp.headers_mut().insert(
                            "sec-websocket-protocol",
                            HeaderValue::from_static(SUBPROTOCOL),
                        );
                        Ok(resp)
                    };
                let Ok(ws) = tokio_tungstenite::accept_hdr_async(tcp, check).await else {
                    return;
                };
                seen.connections.fetch_add(1, Ordering::SeqCst);
                let (mut tx, mut rx) = ws.split();
                let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Envelope>();
                let writer = tokio::spawn(async move {
                    while let Some(env) = out_rx.recv().await {
                        let text = serde_json::to_string(&env).unwrap();
                        if tx.send(Message::Text(text)).await.is_err() {
                            return;
                        }
                    }
                });
                while let Some(Ok(msg)) = rx.next().await {
                    let Message::Text(text) = msg else { continue };
                    let env: Envelope = serde_json::from_str(&text).unwrap();
                    seen.methods.lock().unwrap().push(env.method.clone());
                    let params: Value = env.params_as().unwrap_or(Value::Null);
                    let reply = match env.method.as_str() {
                        method::SESSION_OPEN => {
                            seen.session_opens.fetch_add(1, Ordering::SeqCst);
                            let note = Envelope::notification(
                                method::FS_WATCH_EVENT,
                                "",
                                Some(&json!({"events": [{"path": "/x", "op": "write"}]})),
                            )
                            .unwrap();
                            let _ = out_tx.send(note);
                            Envelope::response_ok(&env.id, &json!({"session_id": "s"})).unwrap()
                        }
                        "test.echo" => {
                            let out_tx = out_tx.clone();
                            // Answer out of order to prove id-based multiplexing.
                            let delay = params["n"].as_u64().unwrap_or(0) % 7;
                            tokio::spawn(async move {
                                tokio::time::sleep(Duration::from_millis(delay * 3)).await;
                                let _ =
                                    out_tx.send(Envelope::response_ok(&env.id, &params).unwrap());
                            });
                            continue;
                        }
                        "test.drop_once" => {
                            if seen.dropped_once.fetch_add(1, Ordering::SeqCst) == 0 {
                                break;
                            }
                            Envelope::response_ok(&env.id, &json!({"ok": true})).unwrap()
                        }
                        "test.hang" | method::CANCEL => continue,
                        _ => Envelope::response_err(
                            &env.id,
                            RpcError::new(Errno::NotSup, "unknown method"),
                        ),
                    };
                    let _ = out_tx.send(reply);
                }
                writer.abort();
            });
        }
    });
    format!("ws://{addr}/v1/tunnel")
}

fn client(
    url: &str,
    token: &str,
    reconnects: Arc<AtomicUsize>,
    notes: mpsc::UnboundedSender<Envelope>,
) -> Client {
    let on_connect: OnConnect = Arc::new(move |peer, is_reconnect| {
        let reconnects = Arc::clone(&reconnects);
        Box::pin(async move {
            if is_reconnect {
                reconnects.fetch_add(1, Ordering::SeqCst);
            }
            let req = SessionOpenRequest {
                session_id: "s".into(),
                client_version: "v1".into(),
                workspace_mount: "/workspace".into(),
            };
            peer.call::<_, Value>("s", "", method::SESSION_OPEN, Some(&req))
                .await
                .map(|_| ())
        })
    });
    Client::new(ClientConfig {
        url: url.to_string(),
        auth_token: token.to_string(),
        session_id: "s".into(),
        retry_backoffs: vec![Duration::ZERO, Duration::from_millis(50)],
        on_connect: Some(on_connect),
        notification_handler: Some(Arc::new(move |env| {
            let _ = notes.send(env);
        })),
        ..Default::default()
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_multiplexing_and_notifications() {
    let seen = Arc::new(Seen::default());
    let url = mock_server(Arc::clone(&seen)).await;
    let (ntx, mut nrx) = mpsc::unbounded_channel();

    let bad = client(&url, "wrong", Arc::default(), ntx.clone());
    let err = bad.connect().await.unwrap_err();
    assert!(err.is(Errno::Acces), "{err}");

    let c = client(&url, TOKEN, Arc::default(), ntx);
    c.connect().await.unwrap();
    assert_eq!(c.state(), State::Connected);
    let note = tokio::time::timeout(Duration::from_secs(2), nrx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(note.method, method::FS_WATCH_EVENT);

    let calls = (0..64u64).map(|n| {
        let c = c.clone();
        tokio::spawn(async move {
            let v: Value = c
                .call("", "test.echo", Some(&json!({"n": n})))
                .await
                .unwrap();
            assert_eq!(v["n"], n);
        })
    });
    for h in calls {
        h.await.unwrap();
    }
    let err = c
        .call::<_, Value>("", "test.unknown", Some(&json!({})))
        .await
        .unwrap_err();
    assert!(err.is(Errno::NotSup));
    c.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_reruns_session_open_and_retries_idempotent_calls() {
    let seen = Arc::new(Seen::default());
    let url = mock_server(Arc::clone(&seen)).await;
    let reconnects = Arc::new(AtomicUsize::new(0));
    let (ntx, _nrx) = mpsc::unbounded_channel();
    let c = client(&url, TOKEN, Arc::clone(&reconnects), ntx);
    c.connect().await.unwrap();

    let v: Value = tokio::time::timeout(
        Duration::from_secs(5),
        c.call("idem-1", "test.drop_once", Some(&json!({}))),
    )
    .await
    .expect("retry hung")
    .expect("idempotent call should survive the reconnect");
    assert_eq!(v["ok"], true);
    assert_eq!(seen.connections.load(Ordering::SeqCst), 2);
    assert_eq!(seen.session_opens.load(Ordering::SeqCst), 2);
    assert_eq!(reconnects.load(Ordering::SeqCst), 1);
    assert_eq!(c.state(), State::Connected);
    c.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropped_call_sends_rpc_cancel() {
    let seen = Arc::new(Seen::default());
    let url = mock_server(Arc::clone(&seen)).await;
    let (ntx, _nrx) = mpsc::unbounded_channel();
    let c = client(&url, TOKEN, Arc::default(), ntx);
    c.connect().await.unwrap();
    let r = tokio::time::timeout(
        Duration::from_millis(100),
        c.call::<_, Value>("", "test.hang", Some(&json!({}))),
    )
    .await;
    assert!(r.is_err(), "hang must time out");
    let got_cancel = async {
        loop {
            if seen
                .methods
                .lock()
                .unwrap()
                .iter()
                .any(|m| m == method::CANCEL)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(2), got_cancel)
        .await
        .expect("rpc.cancel not sent");
    c.close();
}
