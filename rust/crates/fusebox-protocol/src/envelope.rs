use std::fmt;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::serde_util::is_false;
use crate::{Errno, JSONRPC_VERSION};

/// JSON-RPC error code used by Go `NewErrnoError`.
pub const ERRNO_ERROR_CODE: i32 = -32001;

/// Multiplexed JSON-RPC 2.0 frame (Go `protocol.Envelope`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Envelope {
    #[serde(default)]
    pub jsonrpc: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub idempotency_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Box<RawValue>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Box<RawValue>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl Envelope {
    pub fn request<P: Serialize + ?Sized>(
        id: impl Into<String>,
        method: impl Into<String>,
        session_id: impl Into<String>,
        idempotency_key: impl Into<String>,
        params: Option<&P>,
    ) -> Result<Envelope, serde_json::Error> {
        Ok(Envelope {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id: id.into(),
            method: method.into(),
            session_id: session_id.into(),
            idempotency_key: idempotency_key.into(),
            params: params.map(serde_json::value::to_raw_value).transpose()?,
            ..Default::default()
        })
    }

    pub fn notification<P: Serialize + ?Sized>(
        method: impl Into<String>,
        session_id: impl Into<String>,
        params: Option<&P>,
    ) -> Result<Envelope, serde_json::Error> {
        Envelope::request("", method, session_id, "", params)
    }

    pub fn response_ok<R: Serialize + ?Sized>(
        id: impl Into<String>,
        result: &R,
    ) -> Result<Envelope, serde_json::Error> {
        Ok(Envelope {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id: id.into(),
            result: Some(serde_json::value::to_raw_value(result)?),
            ..Default::default()
        })
    }

    pub fn response_err(id: impl Into<String>, err: RpcError) -> Envelope {
        Envelope {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id: id.into(),
            error: Some(err),
            ..Default::default()
        }
    }

    /// A frame without `method` but with `id` is a response (Go `readLoop` rule).
    pub fn is_response(&self) -> bool {
        self.method.is_empty() && !self.id.is_empty()
    }

    pub fn is_notification(&self) -> bool {
        !self.method.is_empty() && self.id.is_empty()
    }

    /// Decodes `params`, treating an absent payload as `T::default()` (Go `decodeParams`).
    pub fn params_as<T: DeserializeOwned + Default>(&self) -> Result<T, RpcError> {
        decode_raw(self.params.as_deref())
            .map_err(|e| RpcError::new(Errno::Inval, format!("invalid params: {e}")))
    }

    /// Decodes `result`, treating an absent payload as `T::default()` (Go `Peer.Call`).
    pub fn result_as<T: DeserializeOwned + Default>(&self) -> Result<T, RpcError> {
        decode_raw(self.result.as_deref()).map_err(|e| {
            RpcError::new(
                Errno::Io,
                format!("unmarshal result for {}: {e}", self.method),
            )
        })
    }
}

fn decode_raw<T: DeserializeOwned + Default>(raw: Option<&RawValue>) -> serde_json::Result<T> {
    match raw {
        None => Ok(T::default()),
        Some(r) if r.get().is_empty() => Ok(T::default()),
        Some(r) => serde_json::from_str(r.get()),
    }
}

/// Error frame payload with POSIX errno semantics (Go `protocol.RPCError`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcError {
    #[serde(default)]
    pub code: i32,
    #[serde(default)]
    pub message: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub errno: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub retryable: bool,
}

impl RpcError {
    /// Equivalent of Go `NewErrnoError`.
    pub fn new(errno: Errno, message: impl Into<String>) -> RpcError {
        RpcError {
            code: ERRNO_ERROR_CODE,
            message: message.into(),
            errno: errno.as_str().to_string(),
            retryable: errno.is_retryable(),
        }
    }

    pub fn from_io(err: &std::io::Error) -> RpcError {
        RpcError::new(Errno::from_io_error(err), err.to_string())
    }

    /// Parsed errno; frames without a recognised errno are treated as `EIO` (Go `ToSyscallErrno`).
    pub fn kind(&self) -> Errno {
        Errno::parse(&self.errno).unwrap_or(Errno::Io)
    }

    pub fn is(&self, errno: Errno) -> bool {
        self.errno == errno.as_str()
    }

    #[cfg(unix)]
    pub fn to_libc(&self) -> i32 {
        self.kind().to_libc()
    }
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.errno.is_empty() {
            f.write_str(&self.message)
        } else {
            write!(f, "{}: {}", self.errno, self.message)
        }
    }
}

impl std::error::Error for RpcError {}

impl From<std::io::Error> for RpcError {
    fn from(err: std::io::Error) -> Self {
        RpcError::from_io(&err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FileAttr, StatRequest};

    #[test]
    fn request_matches_go_marshal_byte_for_byte() {
        let env = Envelope::request(
            "r-1",
            "fs.stat",
            "sess-9a1f",
            "",
            Some(&StatRequest {
                path: "/src/main.go".into(),
            }),
        )
        .unwrap();
        assert_eq!(
            serde_json::to_string(&env).unwrap(),
            r#"{"jsonrpc":"2.0","id":"r-1","method":"fs.stat","session_id":"sess-9a1f","params":{"path":"/src/main.go"}}"#
        );
    }

    #[test]
    fn notification_without_params_omits_field() {
        let env = Envelope::notification::<()>("sys.info", "s", None).unwrap();
        assert_eq!(
            serde_json::to_string(&env).unwrap(),
            r#"{"jsonrpc":"2.0","method":"sys.info","session_id":"s"}"#
        );
        assert!(env.is_notification());
    }

    #[test]
    fn decodes_go_error_frame() {
        let raw = r#"{"jsonrpc":"2.0","id":"req-1042","error":{"code":-32001,"message":"file is locked by another process","errno":"EBUSY","retryable":true}}"#;
        let env: Envelope = serde_json::from_str(raw).unwrap();
        assert!(env.is_response());
        let err = env.error.unwrap();
        assert_eq!(err.kind(), Errno::Busy);
        assert!(err.retryable);
        assert_eq!(err.to_string(), "EBUSY: file is locked by another process");
        assert_eq!(
            serde_json::to_string(&err).unwrap(),
            r#"{"code":-32001,"message":"file is locked by another process","errno":"EBUSY","retryable":true}"#
        );
    }

    #[test]
    fn error_without_errno_is_eio_and_omits_fields() {
        let err = RpcError {
            code: -32601,
            message: "nope".into(),
            ..Default::default()
        };
        assert_eq!(err.kind(), Errno::Io);
        assert_eq!(
            serde_json::to_string(&err).unwrap(),
            r#"{"code":-32601,"message":"nope"}"#
        );
    }

    #[test]
    fn new_error_retryable_flag_follows_go() {
        assert!(RpcError::new(Errno::NotConn, "x").retryable);
        assert!(!RpcError::new(Errno::NoEnt, "x").retryable);
        assert_eq!(RpcError::new(Errno::NoEnt, "x").code, ERRNO_ERROR_CODE);
    }

    #[test]
    fn result_decoding_defaults_when_absent() {
        let env: Envelope = serde_json::from_str(r#"{"jsonrpc":"2.0","id":"r-2"}"#).unwrap();
        let attr: FileAttr = env.result_as().unwrap();
        assert_eq!(attr, FileAttr::default());
        let env: Envelope = serde_json::from_str(
            r#"{"jsonrpc":"2.0","id":"r-3","result":{"path":"/a","size":3,"is_dir":false,"mode":420,"mtime_ns":5,"ino_key":"/a"}}"#,
        )
        .unwrap();
        let attr: FileAttr = env.result_as().unwrap();
        assert_eq!(attr.size, 3);
        assert_eq!(attr.mode, 0o644);
    }
}
