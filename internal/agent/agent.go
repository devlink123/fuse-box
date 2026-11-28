package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/devlink123/fuse-box/internal/pathmap"
	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/devlink123/fuse-box/internal/transport"
	"github.com/fsnotify/fsnotify"
)

type Config struct {
	ListenAddr          string
	AuthToken           string
	DeviceID            string
	Mapper              *pathmap.Mapper
	Policy              PolicyChecker
	Auditor             AuditRecorder
	FixedEnv            map[string]string
	PassHostEnvKeys     []string
	FilterSystemFiles   bool
	MaxChunkBytes       int
	SmallFileMaxBytes   int
	LargeFileGuardBytes int64
	MaxExecOutputBytes  int
	EnableWatcher       bool
	SimulatedRTT        time.Duration
}

type openHandle struct {
	id       string
	vpath    string
	hostPath string
	file     *os.File
	writable bool
	// appendMode is true when the guest requested "append". The OS file is
	// deliberately opened WITHOUT os.O_APPEND (Go's (*os.File).WriteAt rejects
	// O_APPEND files); fs.write_at emulates append by seeking to EOF under mu.
	appendMode bool
	// mu serializes the seek-to-end + write sequence for append handles.
	mu sync.Mutex
}

type managedProc struct {
	execID      string
	idemKey     string
	sessionID   string
	command     string
	cwd         string
	pid         int
	process     *os.Process
	guard       *procGuard // Windows Job Object; nil on Unix or when job assignment failed
	pty         ptySession // nil in pipe mode
	stdin       io.WriteCloser
	startedAtNs int64

	mu       sync.Mutex
	running  bool
	exitCode int
	exitErr  string
	doneCh   chan struct{}
}

type idempotencyEntry struct {
	createdAt time.Time
	result    any
}

type sessionState struct {
	id string

	mu          sync.Mutex
	peer        *transport.Peer
	handles     map[string]*openHandle
	procs       map[string]*managedProc
	procsByIdem map[string]*managedProc
	idemCache   map[string]idempotencyEntry
	tcpStreams  map[string]net.Conn
}

func newSessionState(id string) *sessionState {
	return &sessionState{
		id:          id,
		handles:     make(map[string]*openHandle),
		procs:       make(map[string]*managedProc),
		procsByIdem: make(map[string]*managedProc),
		idemCache:   make(map[string]idempotencyEntry),
		tcpStreams:  make(map[string]net.Conn),
	}
}

// Agent serves file RPCs, push-down process execution, fsnotify watch events, and TCP relays on the user's PC.
type Agent struct {
	cfg     Config
	srv     *transport.Server
	watcher *fsnotify.Watcher

	nextHandleID uint64
	nextExecID   uint64

	mu       sync.RWMutex
	sessions map[string]*sessionState
	closed   bool
	stopCh   chan struct{}
}

func New(cfg Config) (*Agent, error) {
	if cfg.Mapper == nil {
		return nil, fmt.Errorf("path mapper is required")
	}
	if cfg.Policy == nil {
		cfg.Policy = allowAllPolicy{}
	}
	if cfg.Auditor == nil {
		cfg.Auditor = noopAuditor{}
	}
	if cfg.DeviceID == "" {
		hn, _ := os.Hostname()
		cfg.DeviceID = hn
	}
	if cfg.MaxChunkBytes <= 0 {
		cfg.MaxChunkBytes = protocol.DefaultMaxChunkBytes
	}
	if cfg.SmallFileMaxBytes <= 0 {
		cfg.SmallFileMaxBytes = protocol.DefaultSmallFileMaxBytes
	}
	if cfg.LargeFileGuardBytes <= 0 {
		cfg.LargeFileGuardBytes = protocol.DefaultLargeFileGuardBytes
	}
	if cfg.MaxExecOutputBytes <= 0 {
		cfg.MaxExecOutputBytes = protocol.DefaultMaxExecOutputBytes
	}
	if len(cfg.PassHostEnvKeys) == 0 {
		cfg.PassHostEnvKeys = []string{
			"PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC",
			"TEMP", "TMP", "USERPROFILE", "HOME", "HOMEDRIVE", "HOMEPATH",
			"LOCALAPPDATA", "APPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)",
			"DOTNET_ROOT", "GOPATH", "GOROOT", "CARGO_HOME", "RUSTUP_HOME",
			"LANG", "LC_ALL", "TZ",
		}
	}

	a := &Agent{
		cfg:      cfg,
		sessions: make(map[string]*sessionState),
		stopCh:   make(chan struct{}),
	}

	a.srv = transport.NewServer(transport.ServerConfig{
		ListenAddr:   cfg.ListenAddr,
		AuthToken:    cfg.AuthToken,
		SimulatedRTT: cfg.SimulatedRTT,
		OnPeer: func(peer *transport.Peer, _ *http.Request) {
			transport.SetPeerHandlers(
				peer,
				func(ctx context.Context, env *protocol.Envelope) (any, error) {
					return a.handleRequest(ctx, peer, env)
				},
				func(env *protocol.Envelope) {
					a.handleNotification(peer, env)
				},
			)
		},
	})

	if cfg.EnableWatcher {
		if err := a.initWatcher(); err != nil {
			// Non-fatal fallback if OS watch limit is reached.
			a.watcher = nil
		}
	}

	return a, nil
}

func (a *Agent) Start() (string, error) {
	return a.srv.Start()
}

func (a *Agent) Addr() string {
	return a.srv.Addr()
}

func (a *Agent) Close() error {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return nil
	}
	a.closed = true
	close(a.stopCh)
	sessions := make([]*sessionState, 0, len(a.sessions))
	for _, s := range a.sessions {
		sessions = append(sessions, s)
	}
	a.sessions = make(map[string]*sessionState)
	a.mu.Unlock()

	for _, s := range sessions {
		a.cleanupSession(s)
	}
	if a.watcher != nil {
		_ = a.watcher.Close()
	}
	return a.srv.Close()
}

func (a *Agent) getOrCreateSession(sessionID string, peer *transport.Peer) *sessionState {
	if sessionID == "" {
		sessionID = "default"
	}
	a.mu.Lock()
	s, ok := a.sessions[sessionID]
	if !ok {
		s = newSessionState(sessionID)
		a.sessions[sessionID] = s
	}
	a.mu.Unlock()

	s.mu.Lock()
	if peer != nil {
		s.peer = peer
	}
	s.mu.Unlock()
	return s
}

func (a *Agent) cleanupSession(s *sessionState) {
	s.mu.Lock()
	handles := make([]*openHandle, 0, len(s.handles))
	for _, h := range s.handles {
		handles = append(handles, h)
	}
	s.handles = make(map[string]*openHandle)

	procs := make([]*managedProc, 0, len(s.procs))
	for _, p := range s.procs {
		procs = append(procs, p)
	}
	s.procs = make(map[string]*managedProc)
	s.procsByIdem = make(map[string]*managedProc)

	conns := make([]net.Conn, 0, len(s.tcpStreams))
	for _, c := range s.tcpStreams {
		conns = append(conns, c)
	}
	s.tcpStreams = make(map[string]net.Conn)
	s.mu.Unlock()

	for _, h := range handles {
		_ = h.file.Close()
	}
	for _, p := range procs {
		p.mu.Lock()
		running := p.running
		p.mu.Unlock()
		if running {
			_ = p.terminate("SIGKILL", true)
		}
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

func (a *Agent) capabilities() protocol.Capabilities {
	return protocol.Capabilities{
		ProtocolVersion:     protocol.Version,
		HostOS:              collectHostMetrics(a.cfg.Mapper.HostRoot()).HostOS,
		HostArch:            collectHostMetrics(a.cfg.Mapper.HostRoot()).HostArch,
		CaseSensitive:       a.cfg.Mapper.CaseSensitive(),
		WindowsSemantics:    a.cfg.Mapper.WindowsSemantics(),
		MaxChunkBytes:       a.cfg.MaxChunkBytes,
		SmallFileMaxBytes:   a.cfg.SmallFileMaxBytes,
		LargeFileGuardBytes: a.cfg.LargeFileGuardBytes,
		MaxExecOutputBytes:  a.cfg.MaxExecOutputBytes,
		SupportedShells:     supportedHostShells(),
		SupportsPTY:         ptySupported(),
	}
}

func (a *Agent) lookupIdem(s *sessionState, key string) (any, bool) {
	if key == "" {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, ok := s.idemCache[key]
	if !ok {
		return nil, false
	}
	if time.Since(ent.createdAt) > 10*time.Minute {
		delete(s.idemCache, key)
		return nil, false
	}
	return ent.result, true
}

func (a *Agent) storeIdem(s *sessionState, key string, res any) {
	if key == "" {
		return
	}
	s.mu.Lock()
	if len(s.idemCache) > 2048 {
		cutoff := time.Now().Add(-5 * time.Minute)
		for k, v := range s.idemCache {
			if v.createdAt.Before(cutoff) {
				delete(s.idemCache, k)
			}
		}
	}
	s.idemCache[key] = idempotencyEntry{createdAt: time.Now(), result: res}
	s.mu.Unlock()
}

func (a *Agent) nextHandle() string {
	return fmt.Sprintf("fh-%d", atomic.AddUint64(&a.nextHandleID, 1))
}

func (a *Agent) nextExec() string {
	return fmt.Sprintf("exec-%d", atomic.AddUint64(&a.nextExecID, 1))
}

func decodeParams[T any](raw json.RawMessage) (T, error) {
	var out T
	if len(raw) == 0 {
		return out, nil
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, protocol.NewErrnoError(protocol.ErrnoINVAL, fmt.Sprintf("invalid params: %v", err))
	}
	return out, nil
}

func (a *Agent) handleRequest(ctx context.Context, peer *transport.Peer, env *protocol.Envelope) (any, error) {
	sess := a.getOrCreateSession(env.SessionID, peer)

	switch env.Method {
	case protocol.MethodSessionOpen:
		req, err := decodeParams[protocol.SessionOpenRequest](env.Params)
		if err != nil {
			return nil, err
		}
		sid := req.SessionID
		if sid == "" {
			sid = sess.id
		}
		sess = a.getOrCreateSession(sid, peer)
		a.recordAudit(sess.id, "session", "session.open", req.WorkspaceMount, "", nil, 0)
		return protocol.SessionOpenResponse{
			SessionID:    sess.id,
			Capabilities: a.capabilities(),
			HostMetrics:  collectHostMetrics(a.cfg.Mapper.HostRoot()),
		}, nil

	case protocol.MethodSessionClose:
		req, err := decodeParams[protocol.SessionCloseRequest](env.Params)
		if err != nil {
			return nil, err
		}
		sid := req.SessionID
		if sid == "" {
			sid = sess.id
		}
		a.mu.Lock()
		target, ok := a.sessions[sid]
		if ok {
			delete(a.sessions, sid)
		}
		a.mu.Unlock()
		if ok {
			a.cleanupSession(target)
		}
		a.recordAudit(sid, "session", "session.close", "", "", nil, 0)
		return map[string]bool{"closed": true}, nil

	case protocol.MethodSessionPing:
		req, err := decodeParams[protocol.PingRequest](env.Params)
		if err != nil {
			return nil, err
		}
		return protocol.PingResponse{
			SentAtNs:    req.SentAtNs,
			HostTimeNs:  time.Now().UnixNano(),
			HostMetrics: collectHostMetrics(a.cfg.Mapper.HostRoot()),
		}, nil

	case protocol.MethodSysInfo:
		return collectHostMetrics(a.cfg.Mapper.HostRoot()), nil

	// Filesystem RPCs.
	case protocol.MethodFSStat:
		return a.handleFSStat(ctx, sess, env)
	case protocol.MethodFSBatchStat:
		return a.handleFSBatchStat(ctx, sess, env)
	case protocol.MethodFSListDir:
		return a.handleFSListDir(ctx, sess, env)
	case protocol.MethodFSOpen:
		return a.handleFSOpen(ctx, sess, env)
	case protocol.MethodFSOpenRead:
		return a.handleFSOpenRead(ctx, sess, env)
	case protocol.MethodFSReadAll:
		return a.handleFSReadAll(ctx, sess, env)
	case protocol.MethodFSReadAt:
		return a.handleFSReadAt(ctx, sess, env)
	case protocol.MethodFSWriteAll:
		return a.handleFSWriteAll(ctx, sess, env)
	case protocol.MethodFSCreate:
		return a.handleFSCreate(ctx, sess, env)
	case protocol.MethodFSWriteAt:
		return a.handleFSWriteAt(ctx, sess, env)
	case protocol.MethodFSFlush:
		return a.handleFSFlush(ctx, sess, env)
	case protocol.MethodFSClose:
		return a.handleFSClose(ctx, sess, env)
	case protocol.MethodFSTruncate:
		return a.handleFSTruncate(ctx, sess, env)
	case protocol.MethodFSSetMtime:
		return a.handleFSSetMtime(ctx, sess, env)
	case protocol.MethodFSUnlink:
		return a.handleFSUnlink(ctx, sess, env)
	case protocol.MethodFSMkdir:
		return a.handleFSMkdir(ctx, sess, env)
	case protocol.MethodFSRmdir:
		return a.handleFSRmdir(ctx, sess, env)
	case protocol.MethodFSRename:
		return a.handleFSRename(ctx, sess, env)
	case protocol.MethodFSReadLink:
		return a.handleFSReadLink(ctx, sess, env)

	// Push-down Execution RPCs.
	case protocol.MethodExecStart:
		return a.handleExecStart(ctx, sess, env)
	case protocol.MethodExecStatus:
		return a.handleExecStatus(ctx, sess, env)
	case protocol.MethodExecStdin:
		return a.handleExecStdin(ctx, sess, env)
	case protocol.MethodExecSignal:
		return a.handleExecSignal(ctx, sess, env)
	case protocol.MethodExecList:
		return a.handleExecList(ctx, sess, env)
	case protocol.MethodExecResize:
		return a.handleExecResize(ctx, sess, env)

	// TCP Port Relay RPCs.
	case protocol.MethodNetOpen:
		return a.handleNetOpen(ctx, sess, env)

	default:
		return nil, protocol.NewErrnoError(protocol.ErrnoNOTSUP, fmt.Sprintf("unsupported method %q", env.Method))
	}
}

func (a *Agent) recordAudit(sessionID, category, op, vpath, cmd string, err error, dur time.Duration) {
	vpath = a.cfg.Mapper.SanitizeHostPaths(vpath)
	cmd = a.cfg.Mapper.SanitizeHostPaths(cmd)
	res := "ok"
	errMsg := ""
	if err != nil {
		rpcErr := protocol.AsRPCError(err)
		if rpcErr.Errno == protocol.ErrnoACCES || rpcErr.Errno == protocol.ErrnoPERM {
			res = "denied"
		} else {
			res = "error"
		}
		errMsg = a.cfg.Auditor.ScrubString(a.cfg.Mapper.SanitizeHostPaths(err.Error()))
	}
	a.cfg.Auditor.Record(AuditEvent{
		Timestamp:  time.Now(),
		SessionID:  sessionID,
		DeviceID:   a.cfg.DeviceID,
		Category:   category,
		Operation:  op,
		Path:       vpath,
		Command:    a.cfg.Auditor.ScrubString(cmd),
		Result:     res,
		DurationMs: dur.Milliseconds(),
		Error:      errMsg,
	})
}
