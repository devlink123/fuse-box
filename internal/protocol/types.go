package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
)

const (
	Version     = "v1"
	Subprotocol = "fusebox.v1"
	TunnelPath  = "/v1/tunnel"
	// ReversePath is served by `fusebox-sandbox --listen`; `fusebox-agent connect` dials it outbound.
	ReversePath = "/v1/reverse"
	// RelayAgentPath is served by `fusebox-relay` on its public TLS listener for outbound `fusebox-agent connect`.
	RelayAgentPath = "/v1/relay/agent"
	// RelayAttachPath is served by `fusebox-relay` on its local-only listener for `fusebox-sandbox --server`.
	RelayAttachPath = "/v1/relay/attach"
	// RelayListPath is served by `fusebox-relay` on its local-only listener to list registered targets.
	RelayListPath  = "/v1/relay/list"
	JSONRPCVersion = "2.0"

	DefaultMaxChunkBytes       = 256 * 1024
	DefaultSmallFileMaxBytes   = 64 * 1024
	DefaultLargeFileGuardBytes = 1024 * 1024
	DefaultMaxExecOutputBytes  = 4 * 1024 * 1024
)

// Standard POSIX errno string identifiers carried over the wire.
const (
	ErrnoOK          = ""
	ErrnoNOENT       = "ENOENT"
	ErrnoEXIST       = "EEXIST"
	ErrnoACCES       = "EACCES"
	ErrnoPERM        = "EPERM"
	ErrnoBUSY        = "EBUSY"
	ErrnoAGAIN       = "EAGAIN"
	ErrnoINVAL       = "EINVAL"
	ErrnoNAMETOOLONG = "ENAMETOOLONG"
	ErrnoISDIR       = "EISDIR"
	ErrnoNOTDIR      = "ENOTDIR"
	ErrnoNOTEMPTY    = "ENOTEMPTY"
	ErrnoFBIG        = "EFBIG"
	ErrnoSTALE       = "ESTALE"
	ErrnoNOTCONN     = "ENOTCONN"
	ErrnoIO          = "EIO"
	ErrnoNOSPC       = "ENOSPC"
	ErrnoCANCELED    = "ECANCELED"
	ErrnoNOTSUP      = "ENOTSUP"
	ErrnoEXDEV       = "EXDEV"
)

// Method names for Fuse-Box v1.
const (
	MethodCancel = "rpc.cancel"

	MethodSessionOpen  = "session.open"
	MethodSessionClose = "session.close"
	MethodSessionPing  = "session.ping"
	MethodSysInfo      = "sys.info"

	MethodFSStat       = "fs.stat"
	MethodFSBatchStat  = "fs.batch_stat"
	MethodFSListDir    = "fs.list_dir"
	MethodFSOpen       = "fs.open"
	MethodFSOpenRead   = "fs.open_read"
	MethodFSReadAll    = "fs.read_all"
	MethodFSReadAt     = "fs.read_at"
	MethodFSWriteAll   = "fs.write_all"
	MethodFSCreate     = "fs.create"
	MethodFSWriteAt    = "fs.write_at"
	MethodFSFlush      = "fs.flush"
	MethodFSClose      = "fs.close"
	MethodFSTruncate   = "fs.truncate"
	MethodFSSetMtime   = "fs.set_mtime"
	MethodFSUnlink     = "fs.unlink"
	MethodFSMkdir      = "fs.mkdir"
	MethodFSRmdir      = "fs.rmdir"
	MethodFSRename     = "fs.rename"
	MethodFSReadLink   = "fs.read_link"
	MethodFSSymlink    = "fs.symlink"
	MethodFSLink       = "fs.link"
	MethodFSSetMode    = "fs.set_mode"
	MethodFSWatchEvent = "fs.watch_event"

	MethodExecStart  = "exec.start"
	MethodExecStatus = "exec.status"
	MethodExecLogs   = "exec.logs"
	MethodExecStdin  = "exec.stdin"
	MethodExecSignal = "exec.signal"
	MethodExecList   = "exec.list"
	MethodExecResize = "exec.resize"
	MethodExecOutput = "exec.output"
	MethodExecExit   = "exec.exit"

	MethodNetOpen  = "net.open"
	MethodNetData  = "net.data"
	MethodNetClose = "net.close"

	MethodAuditReport = "audit.report"
)

// AuditReportNotification is emitted by guest virtualized system/fs telemetry (proxy-bash, fusefs).
type AuditReportNotification struct {
	Category   string `json:"category"`          // "sys" or "fs"
	Operation  string `json:"operation"`         // e.g. "sys.virtual_cmd", "sys.vproc_read"
	Path       string `json:"path,omitempty"`    // e.g. "/proc/cpuinfo" or guest cwd
	Command    string `json:"command,omitempty"` // e.g. "uname -a", "free -h", "ps aux"
	Detail     string `json:"detail,omitempty"`  // e.g. "exit=0"
	Bytes      int64  `json:"bytes,omitempty"`
	DurationMs int64  `json:"duration_ms,omitempty"`
	Errno      string `json:"errno,omitempty"`
}

// Envelope is the multiplexed JSON-RPC 2.0 message frame.
type Envelope struct {
	JSONRPC        string          `json:"jsonrpc"`
	ID             string          `json:"id,omitempty"`
	Method         string          `json:"method,omitempty"`
	SessionID      string          `json:"session_id,omitempty"`
	IdempotencyKey string          `json:"idempotency_key,omitempty"`
	Params         json.RawMessage `json:"params,omitempty"`
	Result         json.RawMessage `json:"result,omitempty"`
	Error          *RPCError       `json:"error,omitempty"`
}

// RPCError maps remote execution or filesystem failures to OS-compatible errno semantics.
type RPCError struct {
	Code      int    `json:"code"`
	Message   string `json:"message"`
	Errno     string `json:"errno,omitempty"`
	Retryable bool   `json:"retryable,omitempty"`
}

func (e *RPCError) Error() string {
	if e.Errno != "" {
		return fmt.Sprintf("%s: %s", e.Errno, e.Message)
	}
	return e.Message
}

func NewErrnoError(errno, msg string) *RPCError {
	retryable := errno == ErrnoNOTCONN || errno == ErrnoAGAIN
	return &RPCError{
		Code:      -32001,
		Message:   msg,
		Errno:     errno,
		Retryable: retryable,
	}
}

func AsRPCError(err error) *RPCError {
	if err == nil {
		return nil
	}
	var rpcErr *RPCError
	if errors.As(err, &rpcErr) {
		return rpcErr
	}
	return ClassifyOSError(err)
}

type CancelParams struct {
	TargetID string `json:"target_id"`
}

// Session & System Info payloads.

type SessionOpenRequest struct {
	SessionID      string `json:"session_id"`
	ClientVersion  string `json:"client_version"`
	WorkspaceMount string `json:"workspace_mount"`
}

// ExecVenueConfig carries static and dynamic execution-venue rules negotiated between host and guest.
type ExecVenueConfig struct {
	DefaultPhase          string   `yaml:"default_phase,omitempty" json:"default_phase,omitempty"`
	AIAgentPrefixes       []string `yaml:"ai_agent_prefixes,omitempty" json:"ai_agent_prefixes,omitempty"`
	ContainerOnlyTools    []string `yaml:"container_only_tools,omitempty" json:"container_only_tools,omitempty"`
	ContainerOnlyPrefixes []string `yaml:"container_only_prefixes,omitempty" json:"container_only_prefixes,omitempty"`
	HostLocalTools        []string `yaml:"host_local_tools,omitempty" json:"host_local_tools,omitempty"`
	HostLocalPrefixes     []string `yaml:"host_local_prefixes,omitempty" json:"host_local_prefixes,omitempty"`
	IsolateSessionHome    *bool    `yaml:"isolate_session_home,omitempty" json:"isolate_session_home,omitempty"`
	AllowGlobalPkgInstall bool     `yaml:"allow_global_pkg_install,omitempty" json:"allow_global_pkg_install,omitempty"`
	PassHostEnvKeys       []string `yaml:"pass_host_env_keys,omitempty" json:"pass_host_env_keys,omitempty"`
}

type Capabilities struct {
	ProtocolVersion        string           `json:"protocol_version"`
	HostOS                 string           `json:"host_os"`
	HostArch               string           `json:"host_arch"`
	CaseSensitive          bool             `json:"case_sensitive"`
	WindowsSemantics       bool             `json:"windows_semantics"`
	MaxChunkBytes          int              `json:"max_chunk_bytes"`
	SmallFileMaxBytes      int              `json:"small_file_max_bytes"`
	LargeFileGuardBytes    int64            `json:"large_file_guard_bytes"`
	LargeFileGuardExtBytes map[string]int64 `json:"large_file_guard_ext_bytes,omitempty"`
	MaxExecOutputBytes     int              `json:"max_exec_output_bytes"`
	SupportedShells        []string         `json:"supported_shells"`
	SupportsPTY            bool             `json:"supports_pty,omitempty"`
	AllowedPorts           []int            `json:"allowed_ports,omitempty"`
	AllowAllLocalPorts     bool             `json:"allow_all_local_ports,omitempty"`
	ExecVenue              *ExecVenueConfig `json:"exec_venue,omitempty"`
}

// SessionInfo is staged read-only (secret-free) at /opt/fusebox/run/session-info.json
// so shims and AI agent prompt generators can adapt to host capabilities automatically.
type SessionInfo struct {
	SessionID              string           `json:"session_id"`
	Driver                 string           `json:"driver,omitempty"`
	OCINetwork             string           `json:"oci_network,omitempty"`
	WorkspaceMount         string           `json:"workspace_mount"`
	HostOS                 string           `json:"host_os"`
	HostArch               string           `json:"host_arch"`
	WindowsSemantics       bool             `json:"windows_semantics"`
	CaseSensitive          bool             `json:"case_sensitive"`
	SupportedShells        []string         `json:"supported_shells"`
	SupportsPTY            bool             `json:"supports_pty"`
	LargeFileGuardBytes    int64            `json:"large_file_guard_bytes"`
	LargeFileGuardExtBytes map[string]int64 `json:"large_file_guard_ext_bytes,omitempty"`
	AllowedPorts           []int            `json:"allowed_ports,omitempty"`
	AllowAllLocalPorts     bool             `json:"allow_all_local_ports,omitempty"`
	ForwardedPorts         []string         `json:"forwarded_ports,omitempty"`
	Phase                  string           `json:"phase"`
	AgentGuidePath         string           `json:"agent_guide_path,omitempty"`
}

type HostMetrics struct {
	Hostname       string `json:"hostname"`
	Username       string `json:"username"`
	UID            uint32 `json:"uid"`
	GID            uint32 `json:"gid"`
	HomeDir        string `json:"home_dir"`
	HostOS         string `json:"host_os"`
	HostArch       string `json:"host_arch"`
	CPUModel       string `json:"cpu_model"`
	CPUCores       int    `json:"cpu_cores"`
	TotalMemBytes  uint64 `json:"total_mem_bytes"`
	FreeMemBytes   uint64 `json:"free_mem_bytes"`
	TotalDiskBytes uint64 `json:"total_disk_bytes"`
	FreeDiskBytes  uint64 `json:"free_disk_bytes"`
	UptimeSeconds  uint64 `json:"uptime_seconds"`
	Timezone       string `json:"timezone"`
	UTCOffsetSec   int    `json:"utc_offset_sec"`
	HostTimeUnixNs int64  `json:"host_time_unix_ns"`
}

type SessionOpenResponse struct {
	SessionID    string       `json:"session_id"`
	Capabilities Capabilities `json:"capabilities"`
	HostMetrics  HostMetrics  `json:"host_metrics"`
}

type SessionCloseRequest struct {
	SessionID string `json:"session_id"`
}

type PingRequest struct {
	SentAtNs int64 `json:"sent_at_ns"`
}

type PingResponse struct {
	SentAtNs    int64       `json:"sent_at_ns"`
	HostTimeNs  int64       `json:"host_time_ns"`
	HostMetrics HostMetrics `json:"host_metrics"`
}

// Filesystem RPC payloads.

type FileAttr struct {
	Path      string `json:"path"`
	RealName  string `json:"real_name"`
	IsDir     bool   `json:"is_dir"`
	IsSymlink bool   `json:"is_symlink"`
	ReadOnly  bool   `json:"read_only"`
	Size      int64  `json:"size"`
	Mode      uint32 `json:"mode"`
	MtimeNs   int64  `json:"mtime_ns"`
	InoKey    string `json:"ino_key"`
}

type DirEntry struct {
	Name      string   `json:"name"`
	IsDir     bool     `json:"is_dir"`
	IsSymlink bool     `json:"is_symlink"`
	Mode      uint32   `json:"mode"`
	Size      int64    `json:"size"`
	MtimeNs   int64    `json:"mtime_ns"`
	Attr      FileAttr `json:"attr"`
}

type StatRequest struct {
	Path string `json:"path"`
}

type BatchStatRequest struct {
	Paths []string `json:"paths"`
}

type BatchStatResponse struct {
	Entries map[string]*FileAttr `json:"entries"`
}

type ListDirRequest struct {
	Path   string `json:"path"`
	Offset int    `json:"offset"`
	Limit  int    `json:"limit"`
}

type ListDirResponse struct {
	Entries    []DirEntry `json:"entries"`
	NextOffset int        `json:"next_offset"`
	HasMore    bool       `json:"has_more"`
}

type OpenRequest struct {
	Path  string `json:"path"`
	Flags string `json:"flags"` // rdonly, wronly, rdwr, append, trunc, create, excl (pipe-delimited)
	Mode  uint32 `json:"mode"`
}

type OpenResponse struct {
	HandleID string   `json:"handle_id"`
	Attr     FileAttr `json:"attr"`
}

type OpenReadRequest struct {
	Path      string `json:"path"`
	MaxBytes  int    `json:"max_bytes"`
	AutoClose bool   `json:"auto_close"`
}

type OpenReadResponse struct {
	HandleID string   `json:"handle_id,omitempty"`
	Attr     FileAttr `json:"attr"`
	Data     []byte   `json:"data"`
	EOF      bool     `json:"eof"`
}

type ReadAllRequest struct {
	Path     string `json:"path"`
	MaxBytes int    `json:"max_bytes"`
}

type ReadAllResponse struct {
	Attr FileAttr `json:"attr"`
	Data []byte   `json:"data"`
}

type ReadAtRequest struct {
	HandleID string `json:"handle_id"`
	Offset   int64  `json:"offset"`
	Length   int    `json:"length"`
}

type ReadAtResponse struct {
	Data []byte `json:"data"`
	EOF  bool   `json:"eof"`
}

type WriteAllRequest struct {
	Path            string `json:"path"`
	Data            []byte `json:"data"`
	Mode            uint32 `json:"mode"`
	ExpectedMtimeNs int64  `json:"expected_mtime_ns,omitempty"`
}

type WriteAllResponse struct {
	Attr FileAttr `json:"attr"`
}

type CreateRequest struct {
	Path string `json:"path"`
	Mode uint32 `json:"mode"`
	Excl bool   `json:"excl"`
}

type CreateResponse struct {
	HandleID string   `json:"handle_id"`
	Attr     FileAttr `json:"attr"`
}

type WriteAtRequest struct {
	HandleID string `json:"handle_id"`
	Offset   int64  `json:"offset"`
	Data     []byte `json:"data"`
}

type WriteAtResponse struct {
	Written int `json:"written"`
}

type HandleRequest struct {
	HandleID string `json:"handle_id"`
}

type TruncateRequest struct {
	Path            string `json:"path"`
	Size            int64  `json:"size"`
	ExpectedMtimeNs int64  `json:"expected_mtime_ns,omitempty"`
}

type SetMtimeRequest struct {
	Path    string `json:"path"`
	MtimeNs int64  `json:"mtime_ns"`
}

type PathRequest struct {
	Path string `json:"path"`
}

type MkdirRequest struct {
	Path string `json:"path"`
	Mode uint32 `json:"mode"`
}

type RenameRequest struct {
	OldPath string `json:"old_path"`
	NewPath string `json:"new_path"`
}

type ReadLinkResponse struct {
	Target string `json:"target"`
}

type SymlinkRequest struct {
	Path   string `json:"path"`
	Target string `json:"target"`
}

type LinkRequest struct {
	OldPath string `json:"old_path"`
	NewPath string `json:"new_path"`
}

type SetModeRequest struct {
	Path string `json:"path"`
	Mode uint32 `json:"mode"`
}

type WatchEvent struct {
	Path string `json:"path"`
	Op   string `json:"op"` // create, write, remove, rename
}

type WatchEventBatch struct {
	Events []WatchEvent `json:"events"`
}

// Push-down Execution payloads.

type ExecStartRequest struct {
	Command   string            `json:"command"`
	Argv      []string          `json:"argv,omitempty"`
	Cwd       string            `json:"cwd"`
	Env       map[string]string `json:"env,omitempty"`
	Shell     string            `json:"shell,omitempty"` // auto, bash, pwsh, none
	TimeoutMs int64             `json:"timeout_ms,omitempty"`
	PTY       *PTYOptions       `json:"pty,omitempty"`
}

// PTYOptions requests an interactive pseudo-terminal (Unix /dev/ptmx or Windows ConPTY) for exec.start.
// In PTY mode stdout and stderr are merged into a single "stdout" exec.output stream.
type PTYOptions struct {
	Rows uint16 `json:"rows"`
	Cols uint16 `json:"cols"`
	Term string `json:"term,omitempty"`
}

type ExecStartResponse struct {
	ExecID      string `json:"exec_id"`
	HostPID     int    `json:"host_pid"`
	Reattached  bool   `json:"reattached"`
	StartedAtNs int64  `json:"started_at_ns"`
	AlreadyDone bool   `json:"already_done,omitempty"`
	ExitCode    int    `json:"exit_code,omitempty"`
	// PTY reports whether a pseudo-terminal was actually attached (false when the host fell back to pipes).
	PTY bool `json:"pty,omitempty"`
}

// ExecResizeRequest is accepted both as a fire-and-forget notification and as an RPC call.
type ExecResizeRequest struct {
	ExecID string `json:"exec_id"`
	Rows   uint16 `json:"rows"`
	Cols   uint16 `json:"cols"`
}

type ExecResizeParams = ExecResizeRequest

type ExecStatusRequest struct {
	ExecID         string `json:"exec_id,omitempty"`
	IdempotencyKey string `json:"idempotency_key,omitempty"`
}

type ExecStatusResponse struct {
	Found       bool   `json:"found"`
	ExecID      string `json:"exec_id,omitempty"`
	HostPID     int    `json:"host_pid,omitempty"`
	Running     bool   `json:"running"`
	ExitCode    int    `json:"exit_code"`
	StartedAtNs int64  `json:"started_at_ns,omitempty"`
	Command     string `json:"command,omitempty"`
	Cwd         string `json:"cwd,omitempty"`
}

type ExecLogsRequest struct {
	ExecID    string `json:"exec_id,omitempty"`
	HostPID   int    `json:"host_pid,omitempty"`
	TailBytes int    `json:"tail_bytes,omitempty"`
	Stream    string `json:"stream,omitempty"` // "", "both", "stdout", "stderr"
}

type ExecLogsResponse struct {
	Found           bool   `json:"found"`
	ExecID          string `json:"exec_id,omitempty"`
	HostPID         int    `json:"host_pid,omitempty"`
	Running         bool   `json:"running"`
	ExitCode        int    `json:"exit_code"`
	Command         string `json:"command,omitempty"`
	Cwd             string `json:"cwd,omitempty"`
	Stdout          []byte `json:"stdout,omitempty"`
	Stderr          []byte `json:"stderr,omitempty"`
	StdoutTruncated bool   `json:"stdout_truncated,omitempty"`
	StderrTruncated bool   `json:"stderr_truncated,omitempty"`
}

type ExecStdinRequest struct {
	ExecID string `json:"exec_id"`
	Data   []byte `json:"data,omitempty"`
	EOF    bool   `json:"eof,omitempty"`
}

type ExecSignalRequest struct {
	ExecID string `json:"exec_id"`
	Signal string `json:"signal"` // SIGTERM, SIGKILL, SIGINT
	Tree   bool   `json:"tree"`
}

type ProcessInfo struct {
	ExecID      string `json:"exec_id"`
	HostPID     int    `json:"host_pid"`
	Command     string `json:"command"`
	Cwd         string `json:"cwd"`
	StartedAtNs int64  `json:"started_at_ns"`
	Running     bool   `json:"running"`
}

type ExecListResponse struct {
	Processes []ProcessInfo `json:"processes"`
}

type ExecOutputNotification struct {
	ExecID    string `json:"exec_id"`
	Stream    string `json:"stream"` // stdout, stderr
	Seq       uint64 `json:"seq"`
	Data      []byte `json:"data"`
	Truncated bool   `json:"truncated,omitempty"`
}

type ExecExitNotification struct {
	ExecID     string `json:"exec_id"`
	ExitCode   int    `json:"exit_code"`
	Signal     string `json:"signal,omitempty"`
	Error      string `json:"error,omitempty"`
	Cwd        string `json:"cwd"`
	DurationMs int64  `json:"duration_ms"`
}

// TCP Stream / Port Forwarding payloads.

type NetOpenRequest struct {
	StreamID string `json:"stream_id"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
}

type NetOpenResponse struct {
	RemoteAddr string `json:"remote_addr"`
}

type NetDataNotification struct {
	StreamID string `json:"stream_id"`
	Data     []byte `json:"data"`
}

type NetCloseNotification struct {
	StreamID string `json:"stream_id"`
	Error    string `json:"error,omitempty"`
}
