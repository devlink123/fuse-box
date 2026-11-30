package transport

import (
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/gorilla/websocket"
)

const (
	defaultRelayGracePeriod  = 60 * time.Second
	defaultRelayPingInterval = 25 * time.Second
	defaultMaxRelayAgents    = 256
	defaultMaxRelaySandboxes = 256
	relayWriteTimeout        = 15 * time.Second
)

// RelayTargetStatus describes one registered `<device>/<workspace>` slot in the relay.
type RelayTargetStatus struct {
	Target         string `json:"target"`
	DeviceID       string `json:"device_id"`
	WorkspaceID    string `json:"workspace_id"`
	State          string `json:"state"` // "online" or "reconnecting"
	RemoteAddr     string `json:"remote_addr,omitempty"`
	ConnectedSince string `json:"connected_since,omitempty"`
	ActiveSessions int    `json:"active_sessions"`
}

// RelayConfig configures a multi-device, multi-session Fuse-Box reverse relay.
//
// Security separation:
//   - AgentListenAddr (typically public TLS, e.g. 0.0.0.0:8765) ONLY serves protocol.RelayAgentPath.
//   - AttachListenAddr (loopback TCP or unix:///path) serves protocol.RelayAttachPath and
//     protocol.RelayListPath. Non-loopback TCP is refused unless AllowNonLoopbackAttach is true.
type RelayConfig struct {
	AgentListenAddr        string
	AttachListenAddr       string // e.g. "127.0.0.1:8766" or "unix:///run/fusebox-relay.sock"
	AllowNonLoopbackAttach bool
	AuthToken              string            // shared token for agents (fallback) and local attach
	AttachToken            string            // optional distinct token for local attach/list (defaults to AuthToken)
	DeviceTokens           map[string]string // optional per-device or per-target ("device" or "device/workspace") tokens
	AgentTLSConfig         *tls.Config
	GracePeriod            time.Duration // offline hold window for reconnecting agents (default 60s)
	PingInterval           time.Duration // WebSocket ping interval for agent tunnels (default 25s; <0 disables)
	MaxMessageBytes        int64
	MaxAgentConns          int
	MaxSandboxConns        int
	Logf                   func(format string, args ...any)
}

// Relay multiplexes outbound `fusebox-agent connect` tunnels on one public port and lets local
// `fusebox-sandbox` instances attach by `target=<device>/<workspace>`, supporting multiple
// concurrent sandbox sessions per workspace via transparent request-ID prefixing and session_id routing.
type Relay struct {
	cfg           RelayConfig
	upgrader      websocket.Upgrader
	agentHTTPSrv  *http.Server
	attachHTTPSrv *http.Server
	agentLn       net.Listener
	attachLn      net.Listener
	attachUnix    string

	nextConnID uint64

	mu           sync.Mutex
	closed       bool
	targets      map[string]*relayTarget
	sandboxCount int
	closeOnce    sync.Once
}

type wsWriter struct {
	conn *websocket.Conn
	mu   sync.Mutex
}

func (w *wsWriter) writeText(data []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	_ = w.conn.SetWriteDeadline(time.Now().Add(relayWriteTimeout))
	return w.conn.WriteMessage(websocket.TextMessage, data)
}

func (w *wsWriter) writePing() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(5*time.Second))
}

func (w *wsWriter) close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	_ = w.conn.WriteControl(
		websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
		time.Now().Add(500*time.Millisecond),
	)
	return w.conn.Close()
}

type relaySandbox struct {
	prefix string // e.g. "c1:"
	writer *wsWriter
	target *relayTarget
}

type relayTarget struct {
	key            string
	deviceID       string
	workspaceID    string
	mu             sync.Mutex
	agent          *wsWriter
	agentGen       uint64
	remoteAddr     string
	connectedSince time.Time
	reconnecting   bool
	graceTimer     *time.Timer
	sandboxes      map[*relaySandbox]struct{}
	inFlight       map[string]*relaySandbox // rewrittenID ("c1:r-1") -> sandbox
	sessions       map[string]*relaySandbox // session_id -> sandbox
}

// ValidateRelayID checks that a device or workspace identifier contains only safe characters.
func ValidateRelayID(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return s != "." && s != ".."
}

// SanitizeRelayID turns an arbitrary hostname or folder name into a valid relay identifier,
// falling back to fallback (or "default") if nothing valid remains.
func SanitizeRelayID(raw, fallback string) string {
	var b strings.Builder
	for i := 0; i < len(raw) && b.Len() < 64; i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), ".-")
	if ValidateRelayID(out) {
		return out
	}
	if ValidateRelayID(fallback) {
		return fallback
	}
	return "default"
}

// FormatRelayTarget builds and validates `<device>/<workspace>`.
func FormatRelayTarget(deviceID, workspaceID string) (string, error) {
	d := strings.TrimSpace(deviceID)
	w := strings.TrimSpace(workspaceID)
	if !ValidateRelayID(d) || !ValidateRelayID(w) {
		return "", fmt.Errorf("invalid relay target (device=%q, workspace=%q; want [A-Za-z0-9._-]+)", deviceID, workspaceID)
	}
	return d + "/" + w, nil
}

// NewRelay constructs a Relay after validating auth and listener isolation constraints.
func NewRelay(cfg RelayConfig) (*Relay, error) {
	if strings.TrimSpace(cfg.AuthToken) == "" && len(cfg.DeviceTokens) == 0 {
		return nil, errors.New("relay requires --token or --device-tokens-file")
	}
	if strings.TrimSpace(cfg.AttachToken) == "" {
		cfg.AttachToken = cfg.AuthToken
	}
	if strings.TrimSpace(cfg.AttachToken) == "" {
		return nil, errors.New("relay requires an attach token (--token or --attach-token)")
	}
	if cfg.GracePeriod <= 0 {
		cfg.GracePeriod = defaultRelayGracePeriod
	}
	if cfg.PingInterval == 0 {
		cfg.PingInterval = defaultRelayPingInterval
	}
	if cfg.MaxMessageBytes <= 0 {
		cfg.MaxMessageBytes = defaultMaxMessageBytes
	}
	if cfg.MaxAgentConns <= 0 {
		cfg.MaxAgentConns = defaultMaxRelayAgents
	}
	if cfg.MaxSandboxConns <= 0 {
		cfg.MaxSandboxConns = defaultMaxRelaySandboxes
	}
	if strings.TrimSpace(cfg.AgentListenAddr) == "" {
		cfg.AgentListenAddr = "0.0.0.0:8765"
	}
	if strings.TrimSpace(cfg.AttachListenAddr) == "" {
		cfg.AttachListenAddr = "127.0.0.1:8766"
	}
	if !strings.HasPrefix(cfg.AttachListenAddr, "unix://") && !cfg.AllowNonLoopbackAttach {
		host, _, err := net.SplitHostPort(cfg.AttachListenAddr)
		if err != nil {
			return nil, fmt.Errorf("invalid attach listen addr %q: %w", cfg.AttachListenAddr, err)
		}
		ip := net.ParseIP(strings.Trim(host, "[]"))
		if ip == nil || !ip.IsLoopback() {
			return nil, fmt.Errorf("refusing to bind attach/admin endpoint on non-loopback %q (use 127.0.0.1:<port> or unix:///path)", cfg.AttachListenAddr)
		}
	}

	r := &Relay{
		cfg:     cfg,
		targets: make(map[string]*relayTarget),
		upgrader: websocket.Upgrader{
			Subprotocols: []string{protocol.Subprotocol},
			CheckOrigin:  func(*http.Request) bool { return true },
		},
	}

	agentMux := http.NewServeMux()
	agentMux.HandleFunc(protocol.RelayAgentPath, r.handleAgent)
	r.agentHTTPSrv = &http.Server{Handler: agentMux, ReadHeaderTimeout: 10 * time.Second}

	attachMux := http.NewServeMux()
	attachMux.HandleFunc(protocol.RelayAttachPath, r.handleAttach)
	attachMux.HandleFunc(protocol.RelayListPath, r.handleList)
	r.attachHTTPSrv = &http.Server{Handler: attachMux, ReadHeaderTimeout: 10 * time.Second}

	return r, nil
}

func (r *Relay) logf(format string, args ...any) {
	if r.cfg.Logf != nil {
		r.cfg.Logf(format, args...)
	}
}

// Start binds both the public agent listener and the local attach/admin listener.
func (r *Relay) Start() (agentAddr, attachAddr string, err error) {
	var aLn net.Listener
	if r.cfg.AgentTLSConfig != nil {
		tcfg := r.cfg.AgentTLSConfig.Clone()
		if tcfg.MinVersion == 0 {
			tcfg.MinVersion = tls.VersionTLS12
		}
		aLn, err = tls.Listen("tcp", r.cfg.AgentListenAddr, tcfg)
	} else {
		aLn, err = net.Listen("tcp", r.cfg.AgentListenAddr)
	}
	if err != nil {
		return "", "", fmt.Errorf("listen agent %s: %w", r.cfg.AgentListenAddr, err)
	}

	var lLn net.Listener
	if strings.HasPrefix(r.cfg.AttachListenAddr, "unix://") {
		sockPath := strings.TrimPrefix(r.cfg.AttachListenAddr, "unix://")
		if fi, stErr := os.Lstat(sockPath); stErr == nil {
			if fi.Mode()&os.ModeSocket == 0 {
				_ = aLn.Close()
				return "", "", fmt.Errorf("listen attach %s: path exists and is not a socket", sockPath)
			}
			_ = os.Remove(sockPath)
		}
		lLn, err = net.Listen("unix", sockPath)
		if err == nil {
			if chErr := os.Chmod(sockPath, 0o600); chErr != nil {
				_ = lLn.Close()
				_ = os.Remove(sockPath)
				_ = aLn.Close()
				return "", "", fmt.Errorf("chmod attach socket %s: %w", sockPath, chErr)
			}
			r.attachUnix = sockPath
		}
	} else {
		lLn, err = net.Listen("tcp", r.cfg.AttachListenAddr)
	}
	if err != nil {
		_ = aLn.Close()
		return "", "", fmt.Errorf("listen attach %s: %w", r.cfg.AttachListenAddr, err)
	}

	r.agentLn = aLn
	r.attachLn = lLn
	go func() { _ = r.agentHTTPSrv.Serve(aLn) }()
	go func() { _ = r.attachHTTPSrv.Serve(lLn) }()
	return aLn.Addr().String(), lLn.Addr().String(), nil
}

// Close shuts down both servers and closes all active agent and sandbox connections.
func (r *Relay) Close() error {
	var firstErr error
	r.closeOnce.Do(func() {
		r.mu.Lock()
		r.closed = true
		targets := make([]*relayTarget, 0, len(r.targets))
		for _, t := range r.targets {
			targets = append(targets, t)
		}
		r.targets = make(map[string]*relayTarget)
		r.mu.Unlock()

		for _, t := range targets {
			t.mu.Lock()
			if t.graceTimer != nil {
				t.graceTimer.Stop()
				t.graceTimer = nil
			}
			ag := t.agent
			t.agent = nil
			sbs := make([]*relaySandbox, 0, len(t.sandboxes))
			for sb := range t.sandboxes {
				sbs = append(sbs, sb)
			}
			t.sandboxes = make(map[*relaySandbox]struct{})
			t.inFlight = make(map[string]*relaySandbox)
			t.sessions = make(map[string]*relaySandbox)
			t.mu.Unlock()
			if ag != nil {
				_ = ag.close()
			}
			for _, sb := range sbs {
				_ = sb.writer.close()
			}
		}
		if r.agentHTTPSrv != nil {
			if err := r.agentHTTPSrv.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if r.attachHTTPSrv != nil {
			if err := r.attachHTTPSrv.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if r.attachUnix != "" {
			_ = os.Remove(r.attachUnix)
		}
	})
	return firstErr
}

// ListTargets returns a deterministic snapshot of registered targets.
func (r *Relay) ListTargets() []RelayTargetStatus {
	r.mu.Lock()
	targets := make([]*relayTarget, 0, len(r.targets))
	for _, t := range r.targets {
		targets = append(targets, t)
	}
	r.mu.Unlock()

	out := make([]RelayTargetStatus, 0, len(targets))
	for _, t := range targets {
		t.mu.Lock()
		state := "reconnecting"
		var since string
		if t.agent != nil {
			state = "online"
			since = t.connectedSince.UTC().Format(time.RFC3339)
		}
		out = append(out, RelayTargetStatus{
			Target:         t.key,
			DeviceID:       t.deviceID,
			WorkspaceID:    t.workspaceID,
			State:          state,
			RemoteAddr:     t.remoteAddr,
			ConnectedSince: since,
			ActiveSessions: len(t.sandboxes),
		})
		t.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Target < out[j].Target })
	return out
}

func extractBearerToken(req *http.Request) string {
	token := strings.TrimSpace(req.Header.Get("X-Fusebox-Token"))
	if token == "" {
		auth := strings.TrimSpace(req.Header.Get("Authorization"))
		if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			token = strings.TrimSpace(auth[7:])
		}
	}
	return token
}

func (r *Relay) checkAgentAuth(req *http.Request, deviceID, target string) bool {
	got := extractBearerToken(req)
	if got == "" {
		return false
	}
	if len(r.cfg.DeviceTokens) > 0 {
		if want, ok := r.cfg.DeviceTokens[target]; ok && want != "" {
			return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
		}
		if want, ok := r.cfg.DeviceTokens[deviceID]; ok && want != "" {
			return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
		}
		if r.cfg.AuthToken == "" {
			return false
		}
	}
	if r.cfg.AuthToken == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(r.cfg.AuthToken)) == 1
}

func (r *Relay) handleList(w http.ResponseWriter, req *http.Request) {
	if !checkBearerAuth(req, r.cfg.AttachToken) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(r.ListTargets())
}

func (r *Relay) handleAgent(w http.ResponseWriter, req *http.Request) {
	deviceID := strings.TrimSpace(req.Header.Get("X-Fusebox-Device"))
	if deviceID == "" {
		deviceID = strings.TrimSpace(req.URL.Query().Get("device"))
	}
	workspaceID := strings.TrimSpace(req.Header.Get("X-Fusebox-Workspace"))
	if workspaceID == "" {
		workspaceID = strings.TrimSpace(req.URL.Query().Get("workspace"))
	}
	targetKey, err := FormatRelayTarget(deviceID, workspaceID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !r.checkAgentAuth(req, deviceID, targetKey) {
		r.logf("rejected unauthenticated agent %s from %s", targetKey, req.RemoteAddr)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		http.Error(w, "relay closed", http.StatusServiceUnavailable)
		return
	}
	if _, exists := r.targets[targetKey]; !exists && len(r.targets) >= r.cfg.MaxAgentConns {
		r.mu.Unlock()
		http.Error(w, "max agent connections reached", http.StatusServiceUnavailable)
		return
	}
	r.mu.Unlock()

	conn, err := r.upgrader.Upgrade(w, req, nil)
	if err != nil {
		return
	}
	conn.SetReadLimit(r.cfg.MaxMessageBytes)
	agWriter := &wsWriter{conn: conn}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		_ = agWriter.close()
		return
	}
	t, exists := r.targets[targetKey]
	if !exists {
		if len(r.targets) >= r.cfg.MaxAgentConns {
			r.mu.Unlock()
			_ = agWriter.close()
			return
		}
		t = &relayTarget{
			key:         targetKey,
			deviceID:    deviceID,
			workspaceID: workspaceID,
			sandboxes:   make(map[*relaySandbox]struct{}),
			inFlight:    make(map[string]*relaySandbox),
			sessions:    make(map[string]*relaySandbox),
		}
		r.targets[targetKey] = t
	}
	t.mu.Lock()
	if t.graceTimer != nil {
		t.graceTimer.Stop()
		t.graceTimer = nil
	}
	oldAgent := t.agent
	t.agent = agWriter
	t.agentGen++
	myGen := t.agentGen
	t.remoteAddr = req.RemoteAddr
	t.connectedSince = time.Now()
	t.reconnecting = false
	// On takeover (a newer agent connection replacing an existing one), force attached sandboxes to
	// reconnect so each Controller performs mandatory cache invalidation and session.open.
	var takeoverSandboxes []*relaySandbox
	if oldAgent != nil {
		for sb := range t.sandboxes {
			takeoverSandboxes = append(takeoverSandboxes, sb)
		}
	}
	t.mu.Unlock()
	r.mu.Unlock()

	if oldAgent != nil {
		_ = oldAgent.close()
	}
	for _, sb := range takeoverSandboxes {
		_ = sb.writer.close()
	}

	r.logf("agent online: %s (from %s)", targetKey, req.RemoteAddr)
	go r.agentReadLoop(t, agWriter, myGen)
}

func (r *Relay) agentReadLoop(t *relayTarget, ag *wsWriter, myGen uint64) {
	pingDone := make(chan struct{})
	defer func() {
		close(pingDone)
		_ = ag.close()
		r.onAgentDisconnect(t, myGen)
	}()

	if r.cfg.PingInterval > 0 {
		pongWait := r.cfg.PingInterval*2 + 10*time.Second
		_ = ag.conn.SetReadDeadline(time.Now().Add(pongWait))
		ag.conn.SetPongHandler(func(string) error {
			return ag.conn.SetReadDeadline(time.Now().Add(pongWait))
		})
		go func() {
			ticker := time.NewTicker(r.cfg.PingInterval)
			defer ticker.Stop()
			for {
				select {
				case <-pingDone:
					return
				case <-ticker.C:
					if err := ag.writePing(); err != nil {
						_ = ag.close()
						return
					}
				}
			}
		}()
	}

	for {
		msgType, data, err := ag.conn.ReadMessage()
		if err != nil {
			return
		}
		if r.cfg.PingInterval > 0 {
			_ = ag.conn.SetReadDeadline(time.Now().Add(r.cfg.PingInterval*2 + 10*time.Second))
		}
		if msgType != websocket.TextMessage {
			continue
		}

		var env protocol.Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			continue
		}

		// 1. Response frame: route by rewritten ID ("c<N>:<origID>") and strip prefix.
		if env.Method == "" && env.ID != "" {
			t.mu.Lock()
			sb, ok := t.inFlight[env.ID]
			if ok {
				delete(t.inFlight, env.ID)
			}
			t.mu.Unlock()
			if !ok {
				continue
			}
			env.ID = strings.TrimPrefix(env.ID, sb.prefix)
			rewritten, err := json.Marshal(&env)
			if err != nil {
				continue
			}
			_ = sb.writer.writeText(rewritten)
			continue
		}

		// 2. Notification / event frame: route by session_id.
		if env.SessionID != "" {
			t.mu.Lock()
			sb, ok := t.sessions[env.SessionID]
			t.mu.Unlock()
			if ok {
				_ = sb.writer.writeText(data)
			}
		}
	}
}

func (r *Relay) onAgentDisconnect(t *relayTarget, gen uint64) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	t.mu.Lock()
	if t.agentGen != gen {
		// Already replaced by a newer agent connection.
		t.mu.Unlock()
		r.mu.Unlock()
		return
	}
	t.agent = nil
	t.reconnecting = true
	// Close attached sandboxes so each Controller enters StateReconnecting and automatically
	// invalidates its FUSE cache + re-runs session.open when the agent returns.
	sbs := make([]*relaySandbox, 0, len(t.sandboxes))
	for sb := range t.sandboxes {
		sbs = append(sbs, sb)
	}
	t.inFlight = make(map[string]*relaySandbox)
	t.sessions = make(map[string]*relaySandbox)

	if t.graceTimer != nil {
		t.graceTimer.Stop()
	}
	grace := r.cfg.GracePeriod
	t.graceTimer = time.AfterFunc(grace, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.closed {
			return
		}
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.agent == nil && t.agentGen == gen {
			delete(r.targets, t.key)
			r.logf("agent grace expired: removed %s", t.key)
		}
	})
	t.mu.Unlock()
	r.mu.Unlock()

	for _, sb := range sbs {
		_ = sb.writer.close()
	}
	r.logf("agent disconnected: %s (holding slot for %s)", t.key, grace)
}

func (r *Relay) handleAttach(w http.ResponseWriter, req *http.Request) {
	if !checkBearerAuth(req, r.cfg.AttachToken) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	targetKey := strings.TrimSpace(req.URL.Query().Get("target"))
	if targetKey == "" {
		http.Error(w, "missing query parameter: target=<device>/<workspace>", http.StatusBadRequest)
		return
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		http.Error(w, "relay closed", http.StatusServiceUnavailable)
		return
	}
	t, exists := r.targets[targetKey]
	if !exists {
		r.mu.Unlock()
		http.Error(w, fmt.Sprintf("target %q not registered", targetKey), http.StatusNotFound)
		return
	}
	if r.sandboxCount >= r.cfg.MaxSandboxConns {
		r.mu.Unlock()
		http.Error(w, "max sandbox connections reached", http.StatusServiceUnavailable)
		return
	}
	t.mu.Lock()
	online := t.agent != nil
	t.mu.Unlock()
	if !online {
		r.mu.Unlock()
		http.Error(w, fmt.Sprintf("target %q is reconnecting", targetKey), http.StatusServiceUnavailable)
		return
	}
	r.sandboxCount++
	r.mu.Unlock()

	conn, err := r.upgrader.Upgrade(w, req, nil)
	if err != nil {
		r.mu.Lock()
		r.sandboxCount--
		r.mu.Unlock()
		return
	}
	conn.SetReadLimit(r.cfg.MaxMessageBytes)

	sb := &relaySandbox{
		prefix: "c" + strconv.FormatUint(atomic.AddUint64(&r.nextConnID, 1), 10) + ":",
		writer: &wsWriter{conn: conn},
		target: t,
	}

	t.mu.Lock()
	if t.agent == nil {
		t.mu.Unlock()
		_ = sb.writer.close()
		r.mu.Lock()
		r.sandboxCount--
		r.mu.Unlock()
		return
	}
	t.sandboxes[sb] = struct{}{}
	t.mu.Unlock()

	go r.sandboxReadLoop(sb)
}

func (r *Relay) sandboxReadLoop(sb *relaySandbox) {
	t := sb.target
	defer func() {
		_ = sb.writer.close()
		t.mu.Lock()
		delete(t.sandboxes, sb)
		for id, owner := range t.inFlight {
			if owner == sb {
				delete(t.inFlight, id)
			}
		}
		for sid, owner := range t.sessions {
			if owner == sb {
				delete(t.sessions, sid)
			}
		}
		t.mu.Unlock()
		r.mu.Lock()
		r.sandboxCount--
		r.mu.Unlock()
	}()

	for {
		msgType, data, err := sb.writer.conn.ReadMessage()
		if err != nil {
			return
		}
		if msgType != websocket.TextMessage {
			continue
		}

		var env protocol.Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			continue
		}

		t.mu.Lock()
		ag := t.agent
		if ag == nil {
			t.mu.Unlock()
			return
		}

		// Validate session ownership on both the envelope and session.{open,close} params
		// so one sandbox can never hijack or close another sandbox's session.
		effectiveSID := env.SessionID
		if (env.Method == protocol.MethodSessionOpen || env.Method == protocol.MethodSessionClose) && len(env.Params) > 0 {
			var sp struct {
				SessionID string `json:"session_id"`
			}
			if json.Unmarshal(env.Params, &sp) == nil && sp.SessionID != "" {
				if effectiveSID != "" && sp.SessionID != effectiveSID {
					t.mu.Unlock()
					if env.ID != "" {
						errResp, _ := json.Marshal(&protocol.Envelope{
							JSONRPC: protocol.JSONRPCVersion,
							ID:      env.ID,
							Error:   protocol.NewErrnoError(protocol.ErrnoACCES, "session_id mismatch between envelope and params"),
						})
						_ = sb.writer.writeText(errResp)
					}
					continue
				}
				effectiveSID = sp.SessionID
			}
		}

		if effectiveSID != "" {
			if existing, ok := t.sessions[effectiveSID]; ok && existing != sb {
				t.mu.Unlock()
				if env.ID != "" {
					errResp, _ := json.Marshal(&protocol.Envelope{
						JSONRPC: protocol.JSONRPCVersion,
						ID:      env.ID,
						Error:   protocol.NewErrnoError(protocol.ErrnoACCES, "session_id already bound to another active sandbox"),
					})
					_ = sb.writer.writeText(errResp)
				}
				continue
			}
			t.sessions[effectiveSID] = sb
		}

		modified := false
		if env.Method == protocol.MethodCancel && len(env.Params) > 0 {
			var cp protocol.CancelParams
			if json.Unmarshal(env.Params, &cp) == nil && cp.TargetID != "" {
				cp.TargetID = sb.prefix + cp.TargetID
				if rawParams, mErr := json.Marshal(cp); mErr == nil {
					env.Params = rawParams
					modified = true
				}
			}
		}

		var forwardPayload []byte
		if env.ID != "" && env.Method != "" {
			rewrittenID := sb.prefix + env.ID
			t.inFlight[rewrittenID] = sb
			env.ID = rewrittenID
			forwardPayload, err = json.Marshal(&env)
			if err != nil {
				delete(t.inFlight, rewrittenID)
				t.mu.Unlock()
				continue
			}
		} else if modified {
			forwardPayload, err = json.Marshal(&env)
			if err != nil {
				forwardPayload = data
			}
		} else {
			forwardPayload = data
		}
		t.mu.Unlock()

		if err := ag.writeText(forwardPayload); err != nil {
			return
		}
	}
}
