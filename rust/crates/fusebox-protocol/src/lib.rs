//! Fuse-Box `v1` wire protocol (see `docs/protocol-v1.md`).
//!
//! Every type in this crate serializes byte-for-byte compatibly with the Go reference
//! implementation in `internal/protocol` and `internal/fusefs/controller.go`:
//! field names, `omitempty` behaviour, Go `[]byte` base64 encoding and Go `nil`
//! slices/maps (`null`) are all mirrored so Rust and Go peers are interchangeable.

pub mod base64_bytes;
pub mod control;
mod envelope;
mod errno;
pub mod method;
mod serde_util;
mod types;

pub use envelope::{Envelope, RpcError};
pub use errno::Errno;
pub use types::*;

pub const VERSION: &str = "v1";
pub const SUBPROTOCOL: &str = "fusebox.v1";
pub const TUNNEL_PATH: &str = "/v1/tunnel";
pub const JSONRPC_VERSION: &str = "2.0";

pub const DEFAULT_MAX_CHUNK_BYTES: i64 = 256 * 1024;
pub const DEFAULT_SMALL_FILE_MAX_BYTES: i64 = 64 * 1024;
pub const DEFAULT_LARGE_FILE_GUARD_BYTES: i64 = 1024 * 1024;
pub const DEFAULT_MAX_EXEC_OUTPUT_BYTES: i64 = 4 * 1024 * 1024;
