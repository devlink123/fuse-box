//! Local `proxy-bash` <-> `fusebox-fused` control socket protocol (Go `internal/fusefs/controller.go`).
//!
//! Framing is newline-delimited JSON. The client writes one [`ControlRequest`] line and the daemon
//! streams [`ControlStreamFrame`] lines back. For `exec_run`, every further client line is an
//! in-band control for the running command ([`OP_STDIN`] with `data`/`eof`, [`OP_RESIZE`] with
//! `rows`/`cols`, [`OP_SIGNAL`] with `signal`); EOF on the client side means the caller went away
//! and the daemon SIGKILLs the host process tree. When `pty` is requested the daemon first sends a
//! [`KIND_STARTED`] frame carrying `exec_id` and whether a PTY was actually attached.
//! [`OP_EXEC_RESIZE`] resizes a running command from a separate connection.
//!
//! Field order and `omitempty` rules match the Go structs so either side's binaries interoperate.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::base64_bytes;
use crate::serde_util::{is_false, is_zero_i32, is_zero_i64, is_zero_u16, null_default};
use crate::{Capabilities, ExecVenueConfig, HostMetrics, PtyOptions};

pub const OP_SYS_SNAPSHOT: &str = "sys_snapshot";
pub const OP_KILL_VPID: &str = "kill_vpid";
pub const OP_BATCH_STAT: &str = "batch_stat";
pub const OP_EXEC_RUN: &str = "exec_run";
pub const OP_EXEC_RESIZE: &str = "exec_resize";
pub const OP_AUDIT_REPORT: &str = "audit_report";
pub const OP_VPROC_READ: &str = "vproc_read";
pub const OP_SET_VENUE_CONFIG: &str = "set_venue_config";
pub const OP_STDIN: &str = "stdin";
pub const OP_RESIZE: &str = "resize";
pub const OP_SIGNAL: &str = "signal";

pub const KIND_SNAPSHOT: &str = "snapshot";
pub const KIND_STARTED: &str = "started";
pub const KIND_STDOUT: &str = "stdout";
pub const KIND_STDERR: &str = "stderr";
pub const KIND_TIMEOUT_NOTICE: &str = "timeout_notice";
pub const KIND_EXIT: &str = "exit";
pub const KIND_ERROR: &str = "error";
pub const KIND_OK: &str = "ok";

/// Matches the Go `bufio.Scanner` buffer limit used by proxy-bash.
pub const MAX_LINE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ControlRequest {
    pub op: String,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub vpid: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub exec_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pty: Option<PtyOptions>,
    #[serde(skip_serializing_if = "is_zero_u16")]
    pub rows: u16,
    #[serde(skip_serializing_if = "is_zero_u16")]
    pub cols: u16,
    #[serde(with = "base64_bytes", skip_serializing_if = "Vec::is_empty")]
    pub data: Vec<u8>,
    #[serde(skip_serializing_if = "is_false")]
    pub eof: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub signal: String,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub paths: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub command: String,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub argv: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cwd: String,
    #[serde(
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "null_default"
    )]
    pub env: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub shell: String,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub timeout_ms: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub idempotency_key: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub category: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub operation: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail: String,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub bytes: i64,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub duration_ms: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub errno: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub venue_config: Option<ExecVenueConfig>,
}

impl ControlRequest {
    pub fn op(op: &str) -> ControlRequest {
        ControlRequest {
            op: op.to_string(),
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ControlStreamFrame {
    pub kind: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub exec_id: String,
    #[serde(skip_serializing_if = "is_false")]
    pub pty: bool,
    #[serde(with = "base64_bytes", skip_serializing_if = "Vec::is_empty")]
    pub data: Vec<u8>,
    #[serde(skip_serializing_if = "is_zero_i32")]
    pub exit_code: i32,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub vpid: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub message: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub errno: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<SysSnapshotResult>,
}

impl ControlStreamFrame {
    pub fn kind(kind: &str) -> ControlStreamFrame {
        ControlStreamFrame {
            kind: kind.to_string(),
            ..Default::default()
        }
    }

    pub fn error(errno: &str, message: impl Into<String>) -> ControlStreamFrame {
        ControlStreamFrame {
            kind: KIND_ERROR.to_string(),
            errno: errno.to_string(),
            message: message.into(),
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SysSnapshotResult {
    pub session_id: String,
    pub workspace_mount: String,
    pub capabilities: Capabilities,
    pub host_metrics: HostMetrics,
    #[serde(deserialize_with = "null_default")]
    pub processes: Vec<PidEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub venue_config: Option<ExecVenueConfig>,
}

/// Virtual PID table row (Go `pidmap.Entry`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PidEntry {
    pub vpid: i64,
    pub exec_id: String,
    pub host_pid: i64,
    pub command: String,
    pub cwd: String,
    pub started_at_ns: i64,
    pub running: bool,
}

/// Serializes one frame as a single `\n`-terminated JSON line (Go `json.Encoder.Encode`).
pub fn encode_line<T: Serialize>(v: &T) -> Vec<u8> {
    let mut out = serde_json::to_vec(v).expect("control frames always serialize");
    out.push(b'\n');
    out
}

/// Parses one line (trailing `\r\n`/`\n` tolerated).
pub fn decode_line<T: for<'de> Deserialize<'de>>(line: &[u8]) -> serde_json::Result<T> {
    let mut end = line.len();
    while end > 0 && (line[end - 1] == b'\n' || line[end - 1] == b'\r') {
        end -= 1;
    }
    serde_json::from_slice(&line[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_proxy_bash_exec_request_decodes() {
        // Exactly what Go proxy-bash `json.NewEncoder(conn).Encode(req)` writes (HTML-escaped `&`).
        let line = b"{\"op\":\"exec_run\",\"command\":\"echo hi \\u0026\\u0026 pwd\",\"cwd\":\"/sub\",\"env\":{\"HOME\":\"/root\"},\"shell\":\"auto\",\"idempotency_key\":\"pbash-1\"}\n";
        let req: ControlRequest = decode_line(line).unwrap();
        assert_eq!(req.op, OP_EXEC_RUN);
        assert_eq!(req.command, "echo hi && pwd");
        assert_eq!(req.env["HOME"], "/root");
        assert_eq!(req.pty, None);
    }

    #[test]
    fn request_encoding_matches_go_field_order() {
        let mut req = ControlRequest::op(OP_EXEC_RUN);
        req.command = "ls".into();
        req.cwd = "/".into();
        req.shell = "auto".into();
        req.idempotency_key = "pbash-x".into();
        assert_eq!(
            encode_line(&req),
            b"{\"op\":\"exec_run\",\"command\":\"ls\",\"cwd\":\"/\",\"shell\":\"auto\",\"idempotency_key\":\"pbash-x\"}\n"
        );
        req.pty = Some(PtyOptions {
            rows: 24,
            cols: 80,
            term: "xterm-256color".into(),
        });
        assert_eq!(
            encode_line(&req),
            b"{\"op\":\"exec_run\",\"pty\":{\"rows\":24,\"cols\":80,\"term\":\"xterm-256color\"},\"command\":\"ls\",\"cwd\":\"/\",\"shell\":\"auto\",\"idempotency_key\":\"pbash-x\"}\n"
        );
        assert_eq!(
            encode_line(&ControlRequest::op(OP_SYS_SNAPSHOT)),
            b"{\"op\":\"sys_snapshot\"}\n"
        );
    }

    #[test]
    fn in_band_controls_match_go() {
        let mut stdin = ControlRequest::op(OP_STDIN);
        stdin.data = b"typed\r".to_vec();
        assert_eq!(
            encode_line(&stdin),
            b"{\"op\":\"stdin\",\"data\":\"dHlwZWQN\"}\n"
        );
        let mut eof = ControlRequest::op(OP_STDIN);
        eof.eof = true;
        assert_eq!(encode_line(&eof), b"{\"op\":\"stdin\",\"eof\":true}\n");
        let mut resize = ControlRequest::op(OP_RESIZE);
        resize.rows = 40;
        resize.cols = 120;
        assert_eq!(
            encode_line(&resize),
            b"{\"op\":\"resize\",\"rows\":40,\"cols\":120}\n"
        );
        let mut standalone = ControlRequest::op(OP_EXEC_RESIZE);
        standalone.exec_id = "exec-3".into();
        standalone.rows = 50;
        standalone.cols = 160;
        assert_eq!(
            encode_line(&standalone),
            b"{\"op\":\"exec_resize\",\"exec_id\":\"exec-3\",\"rows\":50,\"cols\":160}\n"
        );
        let back: ControlRequest = decode_line(&encode_line(&stdin)).unwrap();
        assert_eq!(back, stdin);
    }

    #[test]
    fn stream_frames_match_go_encoder() {
        let mut f = ControlStreamFrame::kind(KIND_STDOUT);
        f.data = b"hello\n".to_vec();
        assert_eq!(
            encode_line(&f),
            b"{\"kind\":\"stdout\",\"data\":\"aGVsbG8K\"}\n"
        );
        let mut exit = ControlStreamFrame::kind(KIND_EXIT);
        exit.vpid = 1200;
        assert_eq!(encode_line(&exit), b"{\"kind\":\"exit\",\"vpid\":1200}\n");
        let back: ControlStreamFrame =
            decode_line(b"{\"kind\":\"exit\",\"vpid\":1200}\r\n").unwrap();
        assert_eq!(back.exit_code, 0);
        let mut started = ControlStreamFrame::kind(KIND_STARTED);
        started.exec_id = "exec-9".into();
        started.pty = true;
        started.vpid = 1201;
        assert_eq!(
            encode_line(&started),
            b"{\"kind\":\"started\",\"exec_id\":\"exec-9\",\"pty\":true,\"vpid\":1201}\n"
        );
        let err = ControlStreamFrame::error("ENOTSUP", "unknown control op");
        assert_eq!(
            encode_line(&err),
            b"{\"kind\":\"error\",\"message\":\"unknown control op\",\"errno\":\"ENOTSUP\"}\n"
        );
    }

    #[test]
    fn snapshot_frame_from_go_decodes() {
        let line = br#"{"kind":"snapshot","snapshot":{"session_id":"s","workspace_mount":"/workspace","capabilities":{"protocol_version":"v1","host_os":"linux","host_arch":"amd64","case_sensitive":true,"windows_semantics":false,"max_chunk_bytes":262144,"small_file_max_bytes":65536,"large_file_guard_bytes":1048576,"max_exec_output_bytes":4194304,"supported_shells":["bash","sh"],"supports_pty":true},"host_metrics":{"hostname":"pc","username":"dev","uid":1000,"gid":1000,"home_dir":"/home/dev","host_os":"linux","host_arch":"amd64","cpu_model":"x","cpu_cores":8,"total_mem_bytes":1,"free_mem_bytes":1,"total_disk_bytes":1,"free_disk_bytes":1,"uptime_seconds":1,"timezone":"UTC","utc_offset_sec":0,"host_time_unix_ns":1},"processes":null}}"#;
        let f: ControlStreamFrame = decode_line(line).unwrap();
        let snap = f.snapshot.unwrap();
        assert_eq!(snap.host_metrics.cpu_cores, 8);
        assert_eq!(snap.capabilities.small_file_max_bytes, 65536);
        assert!(snap.capabilities.supports_pty);
        assert!(snap.processes.is_empty());
    }
}
