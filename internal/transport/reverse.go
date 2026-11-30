package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/gorilla/websocket"
)

// ConnAcceptor yields authenticated WebSocket connections for a passive (listening) Client.
type ConnAcceptor interface {
	Accept(ctx context.Context) (*websocket.Conn, error)
}

// ErrListenerClosed is returned by ReverseListener.Accept after Close.
var ErrListenerClosed = errors.New("reverse listener closed")

// ReverseListenerConfig configures the sandbox-side endpoint that `fusebox-agent connect` dials.
type ReverseListenerConfig struct {
	ListenAddr      string
	AuthToken       string // required (constant-time Bearer / X-Fusebox-Token check)
	TLSConfig       *tls.Config
	MaxMessageBytes int64
	Logf            func(format string, args ...any)
}

// ReverseListener accepts outbound agent connections on protocol.ReversePath.
//
// It is single-session: at most one upgraded connection is queued; a newer authenticated
// connection replaces a queued one, and the passive Client swaps it in for the active peer
// (so a PC that changed networks or woke from sleep takes over immediately).
type ReverseListener struct {
	cfg      ReverseListenerConfig
	upgrader websocket.Upgrader
	httpSrv  *http.Server
	ln       net.Listener

	mu      sync.Mutex
	closed  bool
	pending *websocket.Conn
	notify  chan struct{}
	done    chan struct{}
	once    sync.Once
}

func NewReverseListener(cfg ReverseListenerConfig) (*ReverseListener, error) {
	if strings.TrimSpace(cfg.AuthToken) == "" {
		return nil, fmt.Errorf("reverse listener requires an auth token")
	}
	if cfg.MaxMessageBytes <= 0 {
		cfg.MaxMessageBytes = defaultMaxMessageBytes
	}
	l := &ReverseListener{
		cfg:    cfg,
		notify: make(chan struct{}, 1),
		done:   make(chan struct{}),
		upgrader: websocket.Upgrader{
			Subprotocols: []string{protocol.Subprotocol},
			CheckOrigin:  func(*http.Request) bool { return true },
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc(protocol.ReversePath, l.handle)
	l.httpSrv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	return l, nil
}

func (l *ReverseListener) logf(format string, args ...any) {
	if l.cfg.Logf != nil {
		l.cfg.Logf(format, args...)
	}
}

// Start binds the listener and returns the bound address.
func (l *ReverseListener) Start() (string, error) {
	var (
		ln  net.Listener
		err error
	)
	if l.cfg.TLSConfig != nil {
		tcfg := l.cfg.TLSConfig.Clone()
		if tcfg.MinVersion == 0 {
			tcfg.MinVersion = tls.VersionTLS12
		}
		ln, err = tls.Listen("tcp", l.cfg.ListenAddr, tcfg)
	} else {
		ln, err = net.Listen("tcp", l.cfg.ListenAddr)
	}
	if err != nil {
		return "", err
	}
	l.ln = ln
	go func() { _ = l.httpSrv.Serve(ln) }()
	return ln.Addr().String(), nil
}

func (l *ReverseListener) Addr() string {
	if l.ln == nil {
		return ""
	}
	return l.ln.Addr().String()
}

func (l *ReverseListener) checkAuth(r *http.Request) bool {
	return checkBearerAuth(r, l.cfg.AuthToken)
}

func (l *ReverseListener) handle(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	closed := l.closed
	l.mu.Unlock()
	if closed {
		http.Error(w, "listener closed", http.StatusServiceUnavailable)
		return
	}
	if !l.checkAuth(r) {
		l.logf("rejected unauthenticated reverse connection from %s", r.RemoteAddr)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	conn, err := l.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	conn.SetReadLimit(l.cfg.MaxMessageBytes)
	l.logf("fusebox-agent connected from %s", r.RemoteAddr)

	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		_ = conn.Close()
		return
	}
	old := l.pending
	l.pending = conn
	select {
	case l.notify <- struct{}{}:
	default:
	}
	l.mu.Unlock()

	if old != nil {
		_ = old.Close()
	}
}

// Accept returns the next authenticated connection.
func (l *ReverseListener) Accept(ctx context.Context) (*websocket.Conn, error) {
	for {
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			return nil, ErrListenerClosed
		}
		if l.pending != nil {
			c := l.pending
			l.pending = nil
			l.mu.Unlock()
			return c, nil
		}
		l.mu.Unlock()

		select {
		case <-l.notify:
		case <-l.done:
			return nil, ErrListenerClosed
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (l *ReverseListener) Close() error {
	var err error
	l.once.Do(func() {
		l.mu.Lock()
		l.closed = true
		old := l.pending
		l.pending = nil
		close(l.done)
		l.mu.Unlock()
		if old != nil {
			_ = old.Close()
		}
		err = l.httpSrv.Close()
	})
	return err
}

// ReverseDialerConfig configures `fusebox-agent connect`.
type ReverseDialerConfig struct {
	URL             string
	AuthToken       string
	DeviceID        string // sent as X-Fusebox-Device (used by fusebox-relay)
	WorkspaceID     string // sent as X-Fusebox-Workspace (used by fusebox-relay)
	Security        DialSecurity
	Backoffs        []time.Duration // default 0,1,3,6,15,30s; the last value repeats forever
	DialTimeout     time.Duration
	MaxInFlight     int
	SimulatedRTT    time.Duration
	MaxMessageBytes int64
	// Attach installs request/notification handlers on a new Peer before its read loop starts.
	Attach func(peer *Peer)
	Logf   func(format string, args ...any)
	// OnConnected is called after each successful handshake (tests/observability).
	OnConnected func(peer *Peer)
}

// RunReverseDialer keeps an outbound tunnel to the sandbox alive until ctx is cancelled.
// It returns nil on cancellation, or a fatal error for authentication / TLS trust / transport-policy
// failures that retrying cannot fix.
func RunReverseDialer(ctx context.Context, cfg ReverseDialerConfig) error {
	if cfg.Attach == nil {
		return fmt.Errorf("reverse dialer requires an Attach handler")
	}
	if len(cfg.Backoffs) == 0 {
		cfg.Backoffs = []time.Duration{0, time.Second, 3 * time.Second, 6 * time.Second, 15 * time.Second, 30 * time.Second}
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 15 * time.Second
	}
	if cfg.MaxMessageBytes <= 0 {
		cfg.MaxMessageBytes = defaultMaxMessageBytes
	}
	logf := func(format string, args ...any) {
		if cfg.Logf != nil {
			cfg.Logf(format, args...)
		}
	}

	firstAttempt := true
	retries := 0
	warned := ""
	for {
		if !firstAttempt {
			wait := cfg.Backoffs[min(retries, len(cfg.Backoffs)-1)]
			retries++
			if wait > 0 {
				t := time.NewTimer(wait)
				select {
				case <-ctx.Done():
					t.Stop()
					return nil
				case <-t.C:
				}
			}
		}
		firstAttempt = false
		if ctx.Err() != nil {
			return nil
		}

		planCtx, cancel := context.WithTimeout(ctx, cfg.DialTimeout)
		plan, err := PlanDial(planCtx, cfg.URL, cfg.Security)
		cancel()
		if err != nil {
			if errors.Is(err, ErrInsecureTransport) || errors.Is(err, ErrInvalidDialConfig) {
				return err
			}
			if ctx.Err() != nil {
				return nil
			}
			logf("reverse connect: %v (retrying)", err)
			continue
		}
		if plan.Warning != "" && plan.Warning != warned {
			logf("WARNING: %s", plan.Warning)
			warned = plan.Warning
		}

		hdr := http.Header{}
		if cfg.AuthToken != "" {
			hdr.Set("Authorization", "Bearer "+cfg.AuthToken)
		}
		if d := strings.TrimSpace(cfg.DeviceID); d != "" {
			hdr.Set("X-Fusebox-Device", d)
		}
		if w := strings.TrimSpace(cfg.WorkspaceID); w != "" {
			hdr.Set("X-Fusebox-Workspace", w)
		}
		dialer := websocket.Dialer{
			Subprotocols:     []string{protocol.Subprotocol},
			HandshakeTimeout: cfg.DialTimeout,
			TLSClientConfig:  plan.TLS,
			NetDialContext:   plan.NetDial,
			Proxy:            http.ProxyFromEnvironment,
		}
		if plan.NetDial != nil {
			// Plaintext targets must reach exactly the verified IPs; never route via a proxy.
			dialer.Proxy = nil
		}
		dialCtx, dcancel := context.WithTimeout(ctx, cfg.DialTimeout)
		conn, resp, err := dialer.DialContext(dialCtx, plan.URL.String(), hdr)
		dcancel()
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if resp != nil && resp.StatusCode == http.StatusUnauthorized {
				return fmt.Errorf("remote endpoint rejected the token (401 unauthorized)")
			}
			if resp != nil && resp.StatusCode == http.StatusBadRequest {
				return fmt.Errorf("remote endpoint rejected reverse-connect parameters (400 bad request)")
			}
			if isFatalTLSError(err) {
				if errors.Is(err, ErrFingerprintMismatch) {
					return fmt.Errorf("refusing to connect: %w (the server certificate changed or the connection is being intercepted)", err)
				}
				return fmt.Errorf("refusing to connect: server certificate not trusted: %w (pass --server-fingerprint printed by fusebox-sandbox --listen or fusebox-relay)", err)
			}
			logf("reverse connect %s failed: %v (retrying)", RedactURL(plan.URL.String()), err)
			continue
		}
		conn.SetReadLimit(cfg.MaxMessageBytes)

		peer := NewPeer(conn, PeerOptions{
			MaxInFlight:   cfg.MaxInFlight,
			SimulatedRTT:  cfg.SimulatedRTT,
			DeferReadLoop: true,
		})
		cfg.Attach(peer)
		peer.Start()
		retries = 0
		logf("connected to %s (%s)", RedactURL(plan.URL.String()), plan.Scope)
		if cfg.OnConnected != nil {
			cfg.OnConnected(peer)
		}

		select {
		case <-ctx.Done():
			_ = peer.Close()
			return nil
		case <-peer.Done():
			logf("remote connection lost: %v (reconnecting)", peer.CloseError())
		}
	}
}
