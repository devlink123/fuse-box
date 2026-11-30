//! Request/response/notification payloads (Go `internal/protocol/types.go`).
//!
//! Conventions: Go `int` is `i64`; every struct is `#[serde(default)]` so missing fields decode
//! to Go zero values; `omitempty` fields use `skip_serializing_if`; Go `nil` slices/maps decode via
//! `null_default`; `[]byte` fields use [`crate::base64_bytes`].

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use crate::base64_bytes;
use crate::serde_util::{is_false, is_zero_i32, is_zero_i64, null_default};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CancelParams {
    pub target_id: String,
}

// ---------------------------------------------------------------------------
// Session & system info.

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionOpenRequest {
    pub session_id: String,
    pub client_version: String,
    pub workspace_mount: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExecVenueConfig {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub default_phase: String,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub ai_agent_prefixes: Vec<String>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub container_only_tools: Vec<String>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub container_only_prefixes: Vec<String>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub host_local_tools: Vec<String>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub host_local_prefixes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isolate_session_home: Option<bool>,
    #[serde(skip_serializing_if = "is_false")]
    pub allow_global_pkg_install: bool,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub pass_host_env_keys: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Capabilities {
    pub protocol_version: String,
    pub host_os: String,
    pub host_arch: String,
    pub case_sensitive: bool,
    pub windows_semantics: bool,
    pub max_chunk_bytes: i64,
    pub small_file_max_bytes: i64,
    pub large_file_guard_bytes: i64,
    pub max_exec_output_bytes: i64,
    #[serde(deserialize_with = "null_default")]
    pub supported_shells: Vec<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub supports_pty: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exec_venue: Option<ExecVenueConfig>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostMetrics {
    pub hostname: String,
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub home_dir: String,
    pub host_os: String,
    pub host_arch: String,
    pub cpu_model: String,
    pub cpu_cores: i64,
    pub total_mem_bytes: u64,
    pub free_mem_bytes: u64,
    pub total_disk_bytes: u64,
    pub free_disk_bytes: u64,
    pub uptime_seconds: u64,
    pub timezone: String,
    pub utc_offset_sec: i64,
    pub host_time_unix_ns: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionOpenResponse {
    pub session_id: String,
    pub capabilities: Capabilities,
    pub host_metrics: HostMetrics,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionCloseRequest {
    pub session_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PingRequest {
    pub sent_at_ns: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PingResponse {
    pub sent_at_ns: i64,
    pub host_time_ns: i64,
    pub host_metrics: HostMetrics,
}

// ---------------------------------------------------------------------------
// Filesystem.

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FileAttr {
    pub path: String,
    pub real_name: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub read_only: bool,
    pub size: i64,
    pub mode: u32,
    pub mtime_ns: i64,
    pub ino_key: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DirEntry {
    pub name: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub mode: u32,
    pub size: i64,
    pub mtime_ns: i64,
    pub attr: FileAttr,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StatRequest {
    pub path: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BatchStatRequest {
    #[serde(deserialize_with = "null_default")]
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BatchStatResponse {
    /// `null` values mean the path does not exist (Go `map[string]*FileAttr`).
    #[serde(deserialize_with = "null_default")]
    pub entries: HashMap<String, Option<FileAttr>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ListDirRequest {
    pub path: String,
    pub offset: i64,
    pub limit: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ListDirResponse {
    #[serde(deserialize_with = "null_default")]
    pub entries: Vec<DirEntry>,
    pub next_offset: i64,
    pub has_more: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OpenRequest {
    pub path: String,
    /// Pipe-delimited: `rdonly|wronly|rdwr|append|trunc|create|excl`.
    pub flags: String,
    pub mode: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OpenResponse {
    pub handle_id: String,
    pub attr: FileAttr,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OpenReadRequest {
    pub path: String,
    pub max_bytes: i64,
    pub auto_close: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OpenReadResponse {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub handle_id: String,
    pub attr: FileAttr,
    #[serde(with = "base64_bytes")]
    pub data: Vec<u8>,
    pub eof: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReadAllRequest {
    pub path: String,
    pub max_bytes: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReadAllResponse {
    pub attr: FileAttr,
    #[serde(with = "base64_bytes")]
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReadAtRequest {
    pub handle_id: String,
    pub offset: i64,
    pub length: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReadAtResponse {
    #[serde(with = "base64_bytes")]
    pub data: Vec<u8>,
    pub eof: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WriteAllRequest {
    pub path: String,
    #[serde(with = "base64_bytes")]
    pub data: Vec<u8>,
    pub mode: u32,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub expected_mtime_ns: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WriteAllResponse {
    pub attr: FileAttr,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CreateRequest {
    pub path: String,
    pub mode: u32,
    pub excl: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CreateResponse {
    pub handle_id: String,
    pub attr: FileAttr,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WriteAtRequest {
    pub handle_id: String,
    pub offset: i64,
    #[serde(with = "base64_bytes")]
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WriteAtResponse {
    pub written: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HandleRequest {
    pub handle_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TruncateRequest {
    pub path: String,
    pub size: i64,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub expected_mtime_ns: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SetMtimeRequest {
    pub path: String,
    pub mtime_ns: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PathRequest {
    pub path: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MkdirRequest {
    pub path: String,
    pub mode: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RenameRequest {
    pub old_path: String,
    pub new_path: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReadLinkResponse {
    pub target: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SymlinkRequest {
    pub path: String,
    pub target: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LinkRequest {
    pub old_path: String,
    pub new_path: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SetModeRequest {
    pub path: String,
    pub mode: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WatchEvent {
    pub path: String,
    /// `create`, `write`, `remove` or `rename`.
    pub op: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WatchEventBatch {
    #[serde(deserialize_with = "null_default")]
    pub events: Vec<WatchEvent>,
}

// ---------------------------------------------------------------------------
// Push-down execution.

/// Optional pseudo-terminal request for `exec.start` (Milestone 3 extension; peers that predate
/// it ignore the field and run without a PTY).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PtyOptions {
    pub rows: u16,
    pub cols: u16,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub term: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExecStartRequest {
    pub command: String,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub argv: Vec<String>,
    pub cwd: String,
    #[serde(
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "null_default"
    )]
    pub env: BTreeMap<String, String>,
    /// `auto`, `bash`, `pwsh` or `none`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub shell: String,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub timeout_ms: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pty: Option<PtyOptions>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExecStartResponse {
    pub exec_id: String,
    pub host_pid: i64,
    pub reattached: bool,
    pub started_at_ns: i64,
    #[serde(skip_serializing_if = "is_false")]
    pub already_done: bool,
    #[serde(skip_serializing_if = "is_zero_i32")]
    pub exit_code: i32,
    /// Whether a PTY was actually attached (false when the host fell back to pipes).
    #[serde(skip_serializing_if = "is_false")]
    pub pty: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExecStatusRequest {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub exec_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub idempotency_key: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExecStatusResponse {
    pub found: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub exec_id: String,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub host_pid: i64,
    pub running: bool,
    pub exit_code: i32,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub started_at_ns: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub command: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cwd: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExecStdinRequest {
    pub exec_id: String,
    #[serde(with = "base64_bytes", skip_serializing_if = "Vec::is_empty")]
    pub data: Vec<u8>,
    #[serde(skip_serializing_if = "is_false")]
    pub eof: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExecSignalRequest {
    pub exec_id: String,
    /// `SIGTERM`, `SIGKILL` or `SIGINT`.
    pub signal: String,
    pub tree: bool,
}

/// `exec.resize` payload (Milestone 3 PTY extension).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExecResizeRequest {
    pub exec_id: String,
    pub rows: u16,
    pub cols: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProcessInfo {
    pub exec_id: String,
    pub host_pid: i64,
    pub command: String,
    pub cwd: String,
    pub started_at_ns: i64,
    pub running: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExecListResponse {
    #[serde(deserialize_with = "null_default")]
    pub processes: Vec<ProcessInfo>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExecOutputNotification {
    pub exec_id: String,
    /// `stdout` or `stderr`.
    pub stream: String,
    pub seq: u64,
    #[serde(with = "base64_bytes")]
    pub data: Vec<u8>,
    #[serde(skip_serializing_if = "is_false")]
    pub truncated: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExecExitNotification {
    pub exec_id: String,
    pub exit_code: i32,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub signal: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    pub cwd: String,
    pub duration_ms: i64,
}

/// Guest virtualized system/fs telemetry (`audit.report` notification).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditReportNotification {
    pub category: String,
    pub operation: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub command: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail: String,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub bytes: i64,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub duration_ms: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub errno: String,
}

// ---------------------------------------------------------------------------
// TCP stream relay.

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetOpenRequest {
    pub stream_id: String,
    pub host: String,
    pub port: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetOpenResponse {
    pub remote_addr: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetDataNotification {
    pub stream_id: String,
    #[serde(with = "base64_bytes")]
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetCloseNotification {
    pub stream_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::method;

    fn enc<T: Serialize>(v: &T) -> String {
        serde_json::to_string(v).unwrap()
    }

    // Expected strings below are exactly what Go `json.Marshal` emits for the same values.

    #[test]
    fn audit_report_notification_wire_format() {
        let n = AuditReportNotification {
            category: "sys".into(),
            operation: "sys.virtual_cmd".into(),
            command: "uname -a".into(),
            detail: "exit=0".into(),
            bytes: 64,
            duration_ms: 1,
            ..Default::default()
        };
        assert_eq!(
            enc(&n),
            r#"{"category":"sys","operation":"sys.virtual_cmd","command":"uname -a","detail":"exit=0","bytes":64,"duration_ms":1}"#
        );
        let env = crate::Envelope::notification(method::AUDIT_REPORT, "sess-1", Some(&n)).unwrap();
        assert_eq!(env.method, "audit.report");
        assert_eq!(env.session_id, "sess-1");
    }

    #[test]
    fn write_all_request_wire_format() {
        let mut r = WriteAllRequest {
            path: "/small.json".into(),
            data: b"{}\n".to_vec(),
            mode: 420,
            expected_mtime_ns: 0,
        };
        assert_eq!(
            enc(&r),
            r#"{"path":"/small.json","data":"e30K","mode":420}"#
        );
        r.expected_mtime_ns = 1730000000;
        assert_eq!(
            enc(&r),
            r#"{"path":"/small.json","data":"e30K","mode":420,"expected_mtime_ns":1730000000}"#
        );
    }

    #[test]
    fn write_at_and_stdin_wire_format() {
        let w = WriteAtRequest {
            handle_id: "fh-14".into(),
            offset: 1024,
            data: vec![0, 1, 2, 250],
        };
        assert_eq!(
            enc(&w),
            r#"{"handle_id":"fh-14","offset":1024,"data":"AAEC+g=="}"#
        );
        let s = ExecStdinRequest {
            exec_id: "exec-77".into(),
            data: vec![],
            eof: true,
        };
        assert_eq!(enc(&s), r#"{"exec_id":"exec-77","eof":true}"#);
        let s = ExecStdinRequest {
            exec_id: "exec-77".into(),
            data: b"y\n".to_vec(),
            eof: false,
        };
        assert_eq!(enc(&s), r#"{"exec_id":"exec-77","data":"eQo="}"#);
    }

    #[test]
    fn decodes_go_read_responses() {
        let r: OpenReadResponse = serde_json::from_str(
            r#"{"attr":{"path":"/a.txt","real_name":"a.txt","is_dir":false,"is_symlink":false,"read_only":false,"size":5,"mode":33188,"mtime_ns":1,"ino_key":"/a.txt"},"data":"aGVsbG8=","eof":true}"#,
        )
        .unwrap();
        assert_eq!(r.data, b"hello");
        assert!(r.eof);
        assert!(r.handle_id.is_empty());
        let r: ReadAtResponse = serde_json::from_str(r#"{"data":null,"eof":true}"#).unwrap();
        assert!(r.data.is_empty());
        let r: ReadAllResponse =
            serde_json::from_str(r#"{"attr":{"path":"/x"},"data":"AA=="}"#).unwrap();
        assert_eq!(r.data, vec![0]);
    }

    #[test]
    fn exec_notifications_round_trip() {
        let raw = r#"{"exec_id":"exec-77","stream":"stdout","seq":1,"data":"SGVsbG8gd29ybGQK"}"#;
        let n: ExecOutputNotification = serde_json::from_str(raw).unwrap();
        assert_eq!(n.data, b"Hello world\n");
        assert_eq!(enc(&n), raw);

        let raw = r#"{"exec_id":"exec-77","exit_code":0,"cwd":"/subproject","duration_ms":142}"#;
        let x: ExecExitNotification = serde_json::from_str(raw).unwrap();
        assert_eq!(enc(&x), raw);

        let raw = r#"{"stream_id":"tcp-1","data":"R0VUIC8="}"#;
        let d: NetDataNotification = serde_json::from_str(raw).unwrap();
        assert_eq!(d.data, b"GET /");
        assert_eq!(enc(&d), raw);
    }

    #[test]
    fn exec_start_omitempty_and_pty_extension() {
        let mut r = ExecStartRequest {
            command: "git status --short".into(),
            cwd: "/".into(),
            ..Default::default()
        };
        assert_eq!(enc(&r), r#"{"command":"git status --short","cwd":"/"}"#);
        r.argv = vec!["git".into(), "status".into()];
        r.env.insert("CI".into(), "1".into());
        r.shell = "auto".into();
        r.timeout_ms = 30000;
        r.pty = Some(PtyOptions {
            rows: 24,
            cols: 80,
            term: String::new(),
        });
        assert_eq!(
            enc(&r),
            r#"{"command":"git status --short","argv":["git","status"],"cwd":"/","env":{"CI":"1"},"shell":"auto","timeout_ms":30000,"pty":{"rows":24,"cols":80}}"#
        );
        // A Go peer that predates PTY support simply never sends the field.
        let back: ExecStartRequest =
            serde_json::from_str(r#"{"command":"ls","argv":null,"cwd":"/","env":null}"#).unwrap();
        assert_eq!(back.pty, None);
        assert!(back.argv.is_empty() && back.env.is_empty());
    }

    #[test]
    fn go_nil_collections_decode_as_empty() {
        let l: ListDirResponse =
            serde_json::from_str(r#"{"entries":null,"next_offset":0,"has_more":false}"#).unwrap();
        assert!(l.entries.is_empty());
        let p: ExecListResponse = serde_json::from_str(r#"{"processes":null}"#).unwrap();
        assert!(p.processes.is_empty());
        let w: WatchEventBatch = serde_json::from_str(r#"{"events":null}"#).unwrap();
        assert!(w.events.is_empty());
        let c: Capabilities = serde_json::from_str(r#"{"supported_shells":null}"#).unwrap();
        assert!(c.supported_shells.is_empty());
    }

    #[test]
    fn batch_stat_null_entries_mean_missing() {
        let r: BatchStatResponse =
            serde_json::from_str(r#"{"entries":{"/a":{"path":"/a","size":1},"/b":null}}"#).unwrap();
        assert_eq!(r.entries["/a"].as_ref().unwrap().size, 1);
        assert_eq!(r.entries["/b"], None);
    }

    #[test]
    fn exec_status_and_start_response_omitempty() {
        assert_eq!(
            enc(&ExecStatusResponse::default()),
            r#"{"found":false,"running":false,"exit_code":0}"#
        );
        assert_eq!(
            enc(&ExecStartResponse {
                exec_id: "exec-1".into(),
                host_pid: 42,
                ..Default::default()
            }),
            r#"{"exec_id":"exec-1","host_pid":42,"reattached":false,"started_at_ns":0}"#
        );
    }

    #[test]
    fn link_symlink_set_mode_and_exec_venue_wire_format() {
        assert_eq!(
            enc(&LinkRequest {
                old_path: "/a.txt".into(),
                new_path: "/b.txt".into(),
            }),
            r#"{"old_path":"/a.txt","new_path":"/b.txt"}"#
        );
        assert_eq!(
            enc(&SymlinkRequest {
                path: "/l".into(),
                target: "a.txt".into(),
            }),
            r#"{"path":"/l","target":"a.txt"}"#
        );
        assert_eq!(
            enc(&SetModeRequest {
                path: "/run.sh".into(),
                mode: 0o755,
            }),
            r#"{"path":"/run.sh","mode":493}"#
        );
        let venue = ExecVenueConfig {
            default_phase: "task".into(),
            ai_agent_prefixes: vec!["/opt/fusebox/agents".into()],
            ..Default::default()
        };
        assert_eq!(
            enc(&venue),
            r#"{"default_phase":"task","ai_agent_prefixes":["/opt/fusebox/agents"]}"#
        );
    }
}
