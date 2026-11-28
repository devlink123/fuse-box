//! Guest-side Fuse-Box v1 tunnel transport (Rust port of Go `internal/transport`).
//!
//! * [`Peer`]: one multiplexed JSON-RPC 2.0 WebSocket connection (`fusebox.v1` subprotocol,
//!   `Authorization: Bearer`), concurrent in-flight calls, ordered notification dispatch and
//!   `rpc.cancel` on dropped calls.
//! * [`Client`]: owns the current [`Peer`], reconnects with bounded backoff and re-runs the
//!   `on_connect` hook (`session.open`) so callers transparently survive tunnel blips.
//! * [`PortForwarder`]: TCP listener relay over `net.open` / `net.data` / `net.close`.

mod client;
mod peer;
mod portfwd;

pub use client::{Client, ClientConfig, OnConnect, OnExpire, State};
pub use peer::{NotificationHandler, Peer};
pub use portfwd::PortForwarder;

pub use fusebox_protocol::{Envelope, Errno, RpcError};
