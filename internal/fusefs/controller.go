package fusefs

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/devlink123/fuse-box/internal/cache"
	"github.com/devlink123/fuse-box/internal/pidmap"
	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/devlink123/fuse-box/internal/transport"
	"github.com/devlink123/fuse-box/internal/vproc"
	"github.com/google/uuid"
)

type ControllerConfig struct {
	ServerURL      string
	AuthToken      string
	SessionID      string
	WorkspaceMount string
	ControlSock    string
	VProcDir       string
	ReportTimeout  time.Duration // default 30s per design doc
	RetryBackoffs  []time.Duration
	SimulatedRTT   time.Duration
	CacheConfig    cache.Config
	// Acceptor enables reverse-connect mode (fusebox-sandbox --listen): ServerURL is ignored and the
	// controller waits for fusebox-agent connect to dial in.
	Acceptor transport.ConnAcceptor
	Logf     func(format string, args ...any)
}

type execSubscriber struct {
	outCh  chan protocol.ExecOutputNotification
	exitCh chan protocol.ExecExitNotification
}

// ControlRequest is sent by proxy-bash over the local Unix domain socket.
//
// The first line on a connection selects the operation. For exec_run, further lines on the same connection
// are in-band controls for the running command: "stdin" (Data/EOF), "resize" (Rows/Cols), and "signal".
// A standalone "exec_resize" (ExecID/Rows/Cols) may also be sent on a fresh connection.
type ControlRequest struct {
	Op             string                            `json:"op"` // sys_snapshot, kill_vpid, batch_stat, exec_run, exec_resize | in-band: stdin, resize, signal
	VPID           int                               `json:"vpid,omitempty"`
	ExecID         string                            `json:"exec_id,omitempty"`
	PTY            *protocol.PTYOptions              `json:"pty,omitempty"`
	Rows           uint16                            `json:"rows,omitempty"`
	Cols           uint16                            `json:"cols,omitempty"`
	Data           []byte                            `json:"data,omitempty"`
	EOF            bool                              `json:"eof,omitempty"`
	Signal         string                            `json:"signal,omitempty"`
	Paths          []string                          `json:"paths,omitempty"`
	Command        string                            `json:"command,omitempty"`
	Argv           []string                          `json:"argv,omitempty"`
	Cwd            string                            `json:"cwd,omitempty"`
	Env            map[string]string                 `json:"env,omitempty"`
	Shell          string                            `json:"shell,omitempty"`
	TimeoutMs      int64                             `json:"timeout_ms,omitempty"`
	IdempotencyKey string                            `json:"idempotency_key,omitempty"`
	Report         *protocol.AuditReportNotification `json:"report,omitempty"`
	VenueConfig    *protocol.ExecVenueConfig         `json:"venue_config,omitempty"`
	TailBytes      int                               `json:"tail_bytes,omitempty"`
	Stream         string                            `json:"stream,omitempty"`
}

// ControlStreamFrame is streamed from Controller back to proxy-bash over the Unix socket.
type ControlStreamFrame struct {
	Kind     string                     `json:"kind"` // snapshot, started, stdout, stderr, timeout_notice, exit, error, ok, logs
	ExecID   string                     `json:"exec_id,omitempty"`
	PTY      bool                       `json:"pty,omitempty"`
	Data     []byte                     `json:"data,omitempty"`
	ExitCode int                        `json:"exit_code,omitempty"`
	VPID     int                        `json:"vpid,omitempty"`
	Message  string                     `json:"message,omitempty"`
	Errno    string                     `json:"errno,omitempty"`
	Snapshot *SysSnapshotResult         `json:"snapshot,omitempty"`
	ExecLogs *protocol.ExecLogsResponse `json:"exec_logs,omitempty"`
}

type SysSnapshotResult struct {
	SessionID      string                    `json:"session_id"`
	WorkspaceMount string                    `json:"workspace_mount"`
	Capabilities   protocol.Capabilities     `json:"capabilities"`
	HostMetrics    protocol.HostMetrics      `json:"host_metrics"`
	Processes      []pidmap.Entry            `json:"processes"`
	VenueConfig    *protocol.ExecVenueConfig `json:"venue_config,omitempty"`
}

// Controller coordinates the guest WebSocket tunnel, layered FUSE cache, virtual PID table, synthetic /proc, and proxy-bash socket.
type Controller struct {
	cfg     ControllerConfig
	client  *transport.Client
	cache   *cache.LayeredCache
	pids    *pidmap.Table
	portFwd *transport.PortForwarder

	mu            sync.RWMutex
	caps          protocol.Capabilities
	metrics       protocol.HostMetrics
	venueOverride *protocol.ExecVenueConfig
	subs          map[string]*execSubscriber
	orphanOutputs map[string][]protocol.ExecOutputNotification
	orphanExits   map[string]protocol.ExecExitNotification
	ctrlLn        net.Listener
	closed        bool
}

func NewController(cfg ControllerConfig) *Controller {
	if cfg.SessionID == "" {
		cfg.SessionID = "sess-" + uuid.NewString()[:8]
	}
	if cfg.WorkspaceMount == "" {
		cfg.WorkspaceMount = "/workspace"
	}
	if cfg.ReportTimeout <= 0 {
		cfg.ReportTimeout = 30 * time.Second
	}

	c := &Controller{
		cfg:           cfg,
		cache:         cache.New(cfg.CacheConfig),
		pids:          pidmap.NewTable(),
		subs:          make(map[string]*execSubscriber),
		orphanOutputs: make(map[string][]protocol.ExecOutputNotification),
		orphanExits:   make(map[string]protocol.ExecExitNotification),
	}

	c.client = transport.NewClient(transport.ClientConfig{
		URL:           cfg.ServerURL,
		AuthToken:     cfg.AuthToken,
		SimulatedRTT:  cfg.SimulatedRTT,
		RetryBackoffs: cfg.RetryBackoffs,
		Acceptor:      cfg.Acceptor,
		Logf:          cfg.Logf,
		NotificationHandler: func(env *protocol.Envelope) {
			c.handleNotification(env)
		},
		OnConnect: func(ctx context.Context, peer *transport.Peer, isReconnect bool) error {
			if isReconnect {
				// Mandatory full cache invalidation on reconnect so stale pre-disconnect state is never served.
				c.cache.InvalidateAll()
			}
			start := time.Now()
			var resp protocol.SessionOpenResponse
			err := peer.Call(ctx, cfg.SessionID, "", protocol.MethodSessionOpen, protocol.SessionOpenRequest{
				SessionID:      cfg.SessionID,
				ClientVersion:  protocol.Version,
				WorkspaceMount: cfg.WorkspaceMount,
			}, &resp)
			if err != nil {
				return err
			}
			rtt := time.Since(start)
			c.cache.AdaptToRTT(rtt)

			c.mu.Lock()
			c.caps = resp.Capabilities
			c.metrics = resp.HostMetrics
			c.mu.Unlock()

			c.refreshVProc()
			return nil
		},
		OnExpire: func(_ error) {
			c.cache.InvalidateAll()
		},
	})
	c.portFwd = transport.NewPortForwarder(c.client, cfg.SessionID)
	return c
}

func (c *Controller) Connect(ctx context.Context) error {
	if err := c.client.Connect(ctx); err != nil {
		return err
	}
	// Pre-warm workspace root listing once at session start per design doc ("目录元数据：项目根目录的 listing 可以在会话开始时拉一次").
	_, _ = c.ListDir(ctx, "/")
	if c.cfg.ControlSock != "" {
		if err := c.startControlServer(c.cfg.ControlSock); err != nil {
			_ = c.client.Close()
			return err
		}
	}
	return nil
}

func (c *Controller) Client() *transport.Client               { return c.client }
func (c *Controller) Cache() *cache.LayeredCache              { return c.cache }
func (c *Controller) PIDs() *pidmap.Table                     { return c.pids }
func (c *Controller) PortForwarder() *transport.PortForwarder { return c.portFwd }
func (c *Controller) SessionID() string                       { return c.cfg.SessionID }
func (c *Controller) WorkspaceMount() string                  { return c.cfg.WorkspaceMount }

func (c *Controller) Capabilities() protocol.Capabilities {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.caps
}

func (c *Controller) HostMetrics() protocol.HostMetrics {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.metrics
}

func (c *Controller) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	ln := c.ctrlLn
	c.ctrlLn = nil
	c.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	if c.cfg.ControlSock != "" {
		_ = os.Remove(c.cfg.ControlSock)
	}
	_ = c.portFwd.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = c.client.Call(ctx, c.cfg.SessionID, "", protocol.MethodSessionClose, protocol.SessionCloseRequest{
		SessionID: c.cfg.SessionID,
	}, nil)
	cancel()
	return c.client.Close()
}

func (c *Controller) refreshVProc() {
	if c.cfg.VProcDir == "" {
		return
	}
	c.mu.RLock()
	m := c.metrics
	c.mu.RUnlock()
	_ = vproc.MaterializeOverlay(c.cfg.VProcDir, m, c.pids)
}

func (c *Controller) handleNotification(env *protocol.Envelope) {
	if c.portFwd.HandleNotification(env) {
		return
	}
	switch env.Method {
	case protocol.MethodFSWatchEvent:
		var batch protocol.WatchEventBatch
		if err := json.Unmarshal(env.Params, &batch); err == nil {
			for _, ev := range batch.Events {
				c.cache.InvalidatePath(ev.Path)
			}
		}

	case protocol.MethodExecOutput:
		var out protocol.ExecOutputNotification
		if err := json.Unmarshal(env.Params, &out); err == nil {
			c.mu.Lock()
			sub := c.subs[out.ExecID]
			if sub == nil {
				c.orphanOutputs[out.ExecID] = append(c.orphanOutputs[out.ExecID], out)
			}
			c.mu.Unlock()
			if sub != nil {
				sub.outCh <- out
			}
		}

	case protocol.MethodExecExit:
		var ex protocol.ExecExitNotification
		if err := json.Unmarshal(env.Params, &ex); err == nil {
			c.pids.MarkExited(ex.ExecID)
			// Safety Net 1: Post-command subtree cache invalidation for files written by build/scripts!
			if ex.Cwd != "" {
				c.cache.InvalidateSubtree(ex.Cwd)
			} else {
				c.cache.InvalidateAll()
			}
			c.refreshVProc()

			c.mu.Lock()
			sub := c.subs[ex.ExecID]
			if sub == nil {
				c.orphanExits[ex.ExecID] = ex
			}
			c.mu.Unlock()
			if sub != nil {
				sub.exitCh <- ex
			}
		}
	}
}

// High-level cached filesystem helpers shared by FUSE nodes and batch prefetch.

func normalizeGuestVirtual(vpath string) (string, error) {
	if strings.ContainsRune(vpath, 0) {
		return "", protocol.NewErrnoError(protocol.ErrnoINVAL, "null byte in path")
	}
	if strings.Contains(vpath, `\`) {
		return "", protocol.NewErrnoError(protocol.ErrnoINVAL, "backslash not allowed in guest virtual path")
	}
	for _, seg := range strings.Split(vpath, "/") {
		if seg == ".." {
			return "", protocol.NewErrnoError(protocol.ErrnoACCES, "parent directory traversal '..' is forbidden")
		}
	}
	return path.Clean("/" + strings.TrimPrefix(vpath, "/")), nil
}

func (c *Controller) Stat(ctx context.Context, vpath string) (protocol.FileAttr, error) {
	vpath, err := normalizeGuestVirtual(vpath)
	if err != nil {
		return protocol.FileAttr{}, err
	}
	if c.client.State() == transport.StateExpired {
		return protocol.FileAttr{}, protocol.NewErrnoError(protocol.ErrnoNOTCONN, "mount expired")
	}
	if c.cache.IsNegative(vpath) {
		return protocol.FileAttr{}, protocol.NewErrnoError(protocol.ErrnoNOENT, "cached ENOENT")
	}
	if attr, ok := c.cache.GetAttr(vpath); ok {
		return attr, nil
	}

	var attr protocol.FileAttr
	err = c.client.Call(ctx, c.cfg.SessionID, "", protocol.MethodFSStat, protocol.StatRequest{Path: vpath}, &attr)
	if err != nil {
		rpcErr := protocol.AsRPCError(err)
		if rpcErr.Errno == protocol.ErrnoNOENT {
			c.cache.PutNegative(vpath)
		}
		return protocol.FileAttr{}, err
	}
	c.cache.PutAttr(vpath, attr)
	return attr, nil
}

func (c *Controller) PrefetchBatchStat(ctx context.Context, vpaths []string) (map[string]*protocol.FileAttr, error) {
	var missing []string
	out := make(map[string]*protocol.FileAttr, len(vpaths))
	for _, p := range vpaths {
		np, err := normalizeGuestVirtual(p)
		if err != nil {
			return nil, err
		}
		if c.cache.IsNegative(np) {
			out[np] = nil
			continue
		}
		if attr, ok := c.cache.GetAttr(np); ok {
			cp := attr
			out[np] = &cp
			continue
		}
		missing = append(missing, np)
	}
	if len(missing) == 0 {
		return out, nil
	}

	var resp protocol.BatchStatResponse
	if err := c.client.Call(ctx, c.cfg.SessionID, "", protocol.MethodFSBatchStat, protocol.BatchStatRequest{Paths: missing}, &resp); err != nil {
		return nil, err
	}
	for k, v := range resp.Entries {
		nk := path.Clean("/" + strings.TrimPrefix(k, "/"))
		if v == nil {
			c.cache.PutNegative(nk)
			out[nk] = nil
		} else {
			c.cache.PutAttr(nk, *v)
			cp := *v
			out[nk] = &cp
		}
	}
	return out, nil
}

func (c *Controller) ListDir(ctx context.Context, vpath string) ([]protocol.DirEntry, error) {
	vpath, err := normalizeGuestVirtual(vpath)
	if err != nil {
		return nil, err
	}
	if c.client.State() == transport.StateExpired {
		return nil, protocol.NewErrnoError(protocol.ErrnoNOTCONN, "mount expired")
	}
	if entries, ok := c.cache.GetDir(vpath); ok {
		return entries, nil
	}

	var all []protocol.DirEntry
	offset := 0
	for {
		var resp protocol.ListDirResponse
		if err := c.client.Call(ctx, c.cfg.SessionID, "", protocol.MethodFSListDir, protocol.ListDirRequest{
			Path:   vpath,
			Offset: offset,
			Limit:  512,
		}, &resp); err != nil {
			return nil, err
		}
		all = append(all, resp.Entries...)
		if !resp.HasMore || resp.NextOffset <= offset {
			break
		}
		offset = resp.NextOffset
	}
	c.cache.PutDir(vpath, all)
	return all, nil
}

// Local Unix Domain Control Server for proxy-bash.

func (c *Controller) startControlServer(sockPath string) error {
	_ = os.Remove(sockPath)
	if err := os.MkdirAll(path.Dir(sockPath), 0755); err != nil {
		return err
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return err
	}
	_ = os.Chmod(sockPath, 0666)
	c.mu.Lock()
	c.ctrlLn = ln
	c.mu.Unlock()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go c.handleControlConn(conn)
		}
	}()
	return nil
}

func (c *Controller) handleControlConn(conn net.Conn) {
	defer conn.Close()
	enc := json.NewEncoder(conn)
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	if !scanner.Scan() {
		return
	}

	var req ControlRequest
	if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
		_ = enc.Encode(ControlStreamFrame{Kind: "error", Errno: protocol.ErrnoINVAL, Message: err.Error()})
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Detect client disconnect (e.g., Ctrl-C / SIGTERM in proxy-bash) so we cancel and kill host process tree!
	// Subsequent lines are in-band controls (stdin / resize / signal) for exec_run.
	connClosed := make(chan struct{})
	inbound := make(chan ControlRequest, 64)
	go func() {
		defer func() {
			close(connClosed)
			cancel()
		}()
		for scanner.Scan() {
			var msg ControlRequest
			if json.Unmarshal(scanner.Bytes(), &msg) != nil {
				continue
			}
			select {
			case inbound <- msg:
			case <-ctx.Done():
				return
			}
		}
	}()

	switch req.Op {
	case "sys_snapshot":
		var m protocol.HostMetrics
		if err := c.client.Call(ctx, c.cfg.SessionID, "", protocol.MethodSysInfo, nil, &m); err == nil {
			c.mu.Lock()
			c.metrics = m
			c.mu.Unlock()
		} else {
			m = c.HostMetrics()
		}
		var procResp protocol.ExecListResponse
		var active []pidmap.Entry
		if err := c.client.Call(ctx, c.cfg.SessionID, "", protocol.MethodExecList, nil, &procResp); err == nil {
			active = c.pids.SyncFromHost(procResp.Processes)
		} else {
			active = c.pids.ActiveEntries()
		}
		c.refreshVProc()
		c.mu.RLock()
		venueCfg := c.venueOverride
		if venueCfg == nil {
			venueCfg = c.caps.ExecVenue
		}
		c.mu.RUnlock()
		_ = enc.Encode(ControlStreamFrame{
			Kind: "snapshot",
			Snapshot: &SysSnapshotResult{
				SessionID:      c.cfg.SessionID,
				WorkspaceMount: c.cfg.WorkspaceMount,
				Capabilities:   c.Capabilities(),
				HostMetrics:    m,
				Processes:      active,
				VenueConfig:    venueCfg,
			},
		})

	case "set_venue_config":
		if req.VenueConfig == nil {
			_ = enc.Encode(ControlStreamFrame{Kind: "error", Errno: protocol.ErrnoINVAL, Message: "venue_config is required"})
			return
		}
		cp := *req.VenueConfig
		c.mu.Lock()
		c.venueOverride = &cp
		c.mu.Unlock()
		_ = enc.Encode(ControlStreamFrame{Kind: "ok"})

	case "exec_logs":
		logsReq := protocol.ExecLogsRequest{
			ExecID:    req.ExecID,
			TailBytes: req.TailBytes,
			Stream:    req.Stream,
		}
		if req.VPID > 0 {
			ent, ok := c.pids.LookupVPID(req.VPID)
			if !ok {
				var procResp protocol.ExecListResponse
				if err := c.client.Call(ctx, c.cfg.SessionID, "", protocol.MethodExecList, nil, &procResp); err == nil {
					c.pids.SyncFromHost(procResp.Processes)
					ent, ok = c.pids.LookupVPID(req.VPID)
				}
			}
			if !ok {
				_ = enc.Encode(ControlStreamFrame{
					Kind:    "error",
					Errno:   protocol.ErrnoNOENT,
					Message: fmt.Sprintf("process vpid %d not found in current session", req.VPID),
				})
				return
			}
			logsReq.ExecID = ent.ExecID
			logsReq.HostPID = ent.HostPID
		}
		var logsResp protocol.ExecLogsResponse
		if err := c.client.Call(ctx, c.cfg.SessionID, "", protocol.MethodExecLogs, logsReq, &logsResp); err != nil {
			rpcErr := protocol.AsRPCError(err)
			_ = enc.Encode(ControlStreamFrame{Kind: "error", Errno: rpcErr.Errno, Message: rpcErr.Message})
			return
		}
		_ = enc.Encode(ControlStreamFrame{Kind: "logs", ExecLogs: &logsResp})

	case "kill_vpid":
		ent, ok := c.pids.LookupVPID(req.VPID)
		if !ok || !ent.Running {
			// Refresh from host once in case started from another subshell in same session.
			var procResp protocol.ExecListResponse
			if err := c.client.Call(ctx, c.cfg.SessionID, "", protocol.MethodExecList, nil, &procResp); err == nil {
				c.pids.SyncFromHost(procResp.Processes)
				ent, ok = c.pids.LookupVPID(req.VPID)
			}
		}
		if !ok {
			_ = enc.Encode(ControlStreamFrame{
				Kind:    "error",
				Errno:   protocol.ErrnoNOENT,
				Message: fmt.Sprintf("kill: (%d) - No such process", req.VPID),
			})
			return
		}
		sig := req.Signal
		if sig == "" {
			sig = "SIGTERM"
		}
		if err := c.client.Call(ctx, c.cfg.SessionID, "", protocol.MethodExecSignal, protocol.ExecSignalRequest{
			ExecID: ent.ExecID,
			Signal: sig,
			Tree:   true,
		}, nil); err != nil {
			rpcErr := protocol.AsRPCError(err)
			_ = enc.Encode(ControlStreamFrame{Kind: "error", Errno: rpcErr.Errno, Message: rpcErr.Message})
			return
		}
		c.pids.MarkExited(ent.ExecID)
		_ = enc.Encode(ControlStreamFrame{Kind: "ok"})

	case "batch_stat":
		if _, err := c.PrefetchBatchStat(ctx, req.Paths); err != nil {
			rpcErr := protocol.AsRPCError(err)
			_ = enc.Encode(ControlStreamFrame{Kind: "error", Errno: rpcErr.Errno, Message: rpcErr.Message})
			return
		}
		_ = enc.Encode(ControlStreamFrame{Kind: "ok"})

	case "exec_run":
		c.runControlExec(ctx, connClosed, inbound, enc, req)

	case "audit_report":
		if req.Report != nil {
			_ = c.client.Notify(ctx, c.cfg.SessionID, protocol.MethodAuditReport, *req.Report)
		}
		_ = enc.Encode(ControlStreamFrame{Kind: "ok"})

	case "exec_resize":
		if err := c.ResizeExec(ctx, req.ExecID, req.Rows, req.Cols); err != nil {
			rpcErr := protocol.AsRPCError(err)
			_ = enc.Encode(ControlStreamFrame{Kind: "error", Errno: rpcErr.Errno, Message: rpcErr.Message})
			return
		}
		_ = enc.Encode(ControlStreamFrame{Kind: "ok"})

	default:
		_ = enc.Encode(ControlStreamFrame{Kind: "error", Errno: protocol.ErrnoNOTSUP, Message: "unknown control op"})
	}
}

// ResizeExec forwards a terminal size change to the host as a fire-and-forget exec.resize notification.
func (c *Controller) ResizeExec(ctx context.Context, execID string, rows, cols uint16) error {
	if execID == "" {
		return protocol.NewErrnoError(protocol.ErrnoINVAL, "exec_id required")
	}
	return c.client.Notify(ctx, c.cfg.SessionID, protocol.MethodExecResize, protocol.ExecResizeRequest{
		ExecID: execID,
		Rows:   rows,
		Cols:   cols,
	})
}

// forwardControlInput relays in-band controls in order, off the output path so keystroke RTTs never stall output.
func (c *Controller) forwardControlInput(ctx context.Context, execID string, inbound <-chan ControlRequest) {
	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-inbound:
			switch msg.Op {
			case "stdin":
				_ = c.client.Call(ctx, c.cfg.SessionID, "", protocol.MethodExecStdin, protocol.ExecStdinRequest{
					ExecID: execID,
					Data:   msg.Data,
					EOF:    msg.EOF,
				}, nil)
			case "resize", "exec_resize":
				_ = c.ResizeExec(ctx, execID, msg.Rows, msg.Cols)
			case "signal":
				sig := msg.Signal
				if sig == "" {
					sig = "SIGINT"
				}
				_ = c.client.Call(ctx, c.cfg.SessionID, "", protocol.MethodExecSignal, protocol.ExecSignalRequest{
					ExecID: execID,
					Signal: sig,
				}, nil)
			}
		}
	}
}

func (c *Controller) runControlExec(ctx context.Context, connClosed <-chan struct{}, inbound <-chan ControlRequest, enc *json.Encoder, req ControlRequest) {
	idemKey := req.IdempotencyKey
	if idemKey == "" {
		idemKey = "exec-idem-" + uuid.NewString()
	}

	var startResp protocol.ExecStartResponse
	err := c.client.Call(ctx, c.cfg.SessionID, idemKey, protocol.MethodExecStart, protocol.ExecStartRequest{
		Command:   req.Command,
		Argv:      req.Argv,
		Cwd:       req.Cwd,
		Env:       req.Env,
		Shell:     req.Shell,
		TimeoutMs: req.TimeoutMs,
		PTY:       req.PTY,
	}, &startResp)
	if err != nil {
		rpcErr := protocol.AsRPCError(err)
		_ = enc.Encode(ControlStreamFrame{Kind: "error", Errno: rpcErr.Errno, Message: rpcErr.Message})
		return
	}

	sub := &execSubscriber{
		outCh:  make(chan protocol.ExecOutputNotification, 1024),
		exitCh: make(chan protocol.ExecExitNotification, 4),
	}
	c.mu.Lock()
	c.subs[startResp.ExecID] = sub
	bufferedOut := c.orphanOutputs[startResp.ExecID]
	delete(c.orphanOutputs, startResp.ExecID)
	bufferedExit, hasExit := c.orphanExits[startResp.ExecID]
	delete(c.orphanExits, startResp.ExecID)
	c.mu.Unlock()

	for _, out := range bufferedOut {
		sub.outCh <- out
	}
	if hasExit {
		sub.exitCh <- bufferedExit
	}

	defer func() {
		c.mu.Lock()
		delete(c.subs, startResp.ExecID)
		delete(c.orphanOutputs, startResp.ExecID)
		delete(c.orphanExits, startResp.ExecID)
		c.mu.Unlock()
	}()

	vpidEntry := c.pids.Register(protocol.ProcessInfo{
		ExecID:      startResp.ExecID,
		HostPID:     startResp.HostPID,
		Command:     req.Command,
		Cwd:         req.Cwd,
		StartedAtNs: startResp.StartedAtNs,
		Running:     !startResp.AlreadyDone,
	})
	c.refreshVProc()

	if startResp.AlreadyDone {
		_ = enc.Encode(ControlStreamFrame{Kind: "exit", ExitCode: startResp.ExitCode, VPID: vpidEntry.VPID})
		return
	}

	if req.PTY != nil {
		_ = enc.Encode(ControlStreamFrame{Kind: "started", ExecID: startResp.ExecID, PTY: startResp.PTY, VPID: vpidEntry.VPID})
	}
	go c.forwardControlInput(ctx, startResp.ExecID, inbound)

	reportTicker := time.NewTicker(c.cfg.ReportTimeout)
	defer reportTicker.Stop()
	pollTicker := time.NewTicker(100 * time.Millisecond)
	defer pollTicker.Stop()

	for {
		select {
		case out := <-sub.outCh:
			kind := "stdout"
			if out.Stream == "stderr" {
				kind = "stderr"
			}
			_ = enc.Encode(ControlStreamFrame{Kind: kind, Data: out.Data})

		case ex := <-sub.exitCh:
			// Drain any remaining queued output chunks before sending exit!
			for {
				select {
				case out := <-sub.outCh:
					kind := "stdout"
					if out.Stream == "stderr" {
						kind = "stderr"
					}
					_ = enc.Encode(ControlStreamFrame{Kind: kind, Data: out.Data})
				default:
					_ = enc.Encode(ControlStreamFrame{Kind: "exit", ExitCode: ex.ExitCode, VPID: vpidEntry.VPID})
					return
				}
			}

		case <-pollTicker.C:
			// Reconcile via exec.status in case exec.exit fired in the microsecond before subscriber registration or across reconnect!
			var st protocol.ExecStatusResponse
			if sErr := c.client.Call(ctx, c.cfg.SessionID, "", protocol.MethodExecStatus, protocol.ExecStatusRequest{
				ExecID:         startResp.ExecID,
				IdempotencyKey: idemKey,
			}, &st); sErr == nil && st.Found && !st.Running {
				// Drain buffered output.
				time.Sleep(15 * time.Millisecond)
				for {
					select {
					case out := <-sub.outCh:
						kind := "stdout"
						if out.Stream == "stderr" {
							kind = "stderr"
						}
						_ = enc.Encode(ControlStreamFrame{Kind: kind, Data: out.Data})
					default:
						c.pids.MarkExited(startResp.ExecID)
						if st.Cwd != "" {
							c.cache.InvalidateSubtree(st.Cwd)
						}
						_ = enc.Encode(ControlStreamFrame{Kind: "exit", ExitCode: st.ExitCode, VPID: vpidEntry.VPID})
						return
					}
				}
			}

		case <-reportTicker.C:
			if req.PTY != nil {
				// Interactive sessions are expected to run long; a notice would corrupt the TUI screen.
				continue
			}
			_ = enc.Encode(ControlStreamFrame{
				Kind:    "timeout_notice",
				VPID:    vpidEntry.VPID,
				Message: fmt.Sprintf("[fusebox: command still running on host (vPID %d); interrupt to cancel entire process tree]\n", vpidEntry.VPID),
			})

		case <-connClosed:
			// Caller cancelled (SIGINT/SIGTERM) -> kill entire host process tree and confirm!
			killCtx, killCancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = c.client.Call(killCtx, c.cfg.SessionID, "", protocol.MethodExecSignal, protocol.ExecSignalRequest{
				ExecID: startResp.ExecID,
				Signal: "SIGKILL",
				Tree:   true,
			}, nil)
			killCancel()
			c.pids.MarkExited(startResp.ExecID)
			return
		}
	}
}
