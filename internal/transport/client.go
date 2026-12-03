package transport

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/gorilla/websocket"
)

type State int

const (
	StateDisconnected State = iota
	StateConnected
	StateReconnecting
	StateExpired
)

func (s State) String() string {
	switch s {
	case StateConnected:
		return "connected"
	case StateReconnecting:
		return "reconnecting"
	case StateExpired:
		return "expired"
	default:
		return "disconnected"
	}
}

type ClientConfig struct {
	URL                 string
	AuthToken           string
	TLSConfig           *tls.Config
	MaxInFlight         int
	SimulatedRTT        time.Duration
	RetryBackoffs       []time.Duration // default: [0s, 1s, 3s, 6s, 15s, 30s] (~55-60s bounded grace)
	GracePeriod         time.Duration   // optional max reconnect window; 0 uses sum of RetryBackoffs
	DialTimeout         time.Duration
	RequestHandler      RequestHandler
	NotificationHandler NotificationHandler
	OnConnect           func(ctx context.Context, peer *Peer, isReconnect bool) error
	OnExpire            func(err error)
	// Acceptor switches the Client into passive (reverse-connect) mode: instead of dialing URL it waits
	// for the agent to connect in. A newer accepted connection takes over the active one; after the peer
	// drops, GracePeriod (default 60s) bounds the reconnect wait before the mount is marked expired, but a
	// later agent connection still recovers the session.
	Acceptor ConnAcceptor
	Logf     func(format string, args ...any)
}

// Client manages a persistent WebSocket tunnel with bounded reconnect and fast-fail expiry.
type Client struct {
	cfg ClientConfig

	mu          sync.RWMutex
	peer        *Peer
	state       State
	reconnCond  *sync.Cond
	reconnInPrg bool
	closed      bool

	// passive (Acceptor) mode state
	passiveCancel context.CancelFunc
	graceTimer    *time.Timer
	graceGen      uint64
}

func NewClient(cfg ClientConfig) *Client {
	if len(cfg.RetryBackoffs) == 0 {
		cfg.RetryBackoffs = []time.Duration{0, 1 * time.Second, 3 * time.Second, 6 * time.Second, 15 * time.Second, 30 * time.Second}
		if cfg.GracePeriod <= 0 {
			cfg.GracePeriod = 60 * time.Second
		}
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	c := &Client{
		cfg:   cfg,
		state: StateDisconnected,
	}
	c.reconnCond = sync.NewCond(&c.mu)
	return c
}

func (c *Client) State() State {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.state
}

func (c *Client) SetSimulatedRTT(rtt time.Duration) {
	c.mu.Lock()
	c.cfg.SimulatedRTT = rtt
	if c.peer != nil {
		c.peer.opts.SimulatedRTT = rtt
	}
	c.mu.Unlock()
}

func (c *Client) Connect(ctx context.Context) error {
	if c.cfg.Acceptor != nil {
		return c.connectPassive(ctx)
	}
	peer, err := c.dialOnce(ctx)
	if err != nil {
		return err
	}
	if c.cfg.OnConnect != nil {
		if err := c.cfg.OnConnect(ctx, peer, false); err != nil {
			_ = peer.Close()
			return err
		}
	}
	c.mu.Lock()
	c.peer = peer
	c.state = StateConnected
	c.mu.Unlock()
	return nil
}

func (c *Client) dialOnce(ctx context.Context) (*Peer, error) {
	dialCtx, cancel := context.WithTimeout(ctx, c.cfg.DialTimeout)
	defer cancel()

	hdr := http.Header{}
	if c.cfg.AuthToken != "" {
		hdr.Set("Authorization", "Bearer "+c.cfg.AuthToken)
	}
	dialURL := c.cfg.URL
	dialer := websocket.Dialer{
		Subprotocols:     []string{protocol.Subprotocol},
		HandshakeTimeout: c.cfg.DialTimeout,
		TLSClientConfig:  c.cfg.TLSConfig,
	}
	if strings.HasPrefix(dialURL, "ws+unix://") {
		sockPath, reqPath, err := splitWSUnixURL(dialURL)
		if err != nil {
			return nil, protocol.NewErrnoError(protocol.ErrnoINVAL, err.Error())
		}
		dialURL = "ws://unix" + reqPath
		dialer.NetDialContext = func(dctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dctx, "unix", sockPath)
		}
	}
	conn, resp, err := dialer.DialContext(dialCtx, dialURL, hdr)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusUnauthorized {
			return nil, protocol.NewErrnoError(protocol.ErrnoACCES, "tunnel authentication rejected")
		}
		return nil, protocol.NewErrnoError(protocol.ErrnoNOTCONN, fmt.Sprintf("dial %s: %v", RedactURL(c.cfg.URL), err))
	}

	// Defer the read loop until after `peer` is assigned so OnClose cannot race the
	// local variable write (same pattern as Server.accept / newPeerFromConn).
	var peer *Peer
	peer = NewPeer(conn, PeerOptions{
		MaxInFlight:         c.cfg.MaxInFlight,
		SimulatedRTT:        c.cfg.SimulatedRTT,
		RequestHandler:      c.cfg.RequestHandler,
		NotificationHandler: c.cfg.NotificationHandler,
		DeferReadLoop:       true,
		OnClose: func(closeErr error) {
			c.onPeerClosed(peer, closeErr)
		},
	})
	peer.Start()
	return peer, nil
}

// splitWSUnixURL splits "ws+unix://<sockPath>:<reqPath>[?<query>]" safely even when <sockPath>
// contains a Windows drive colon (e.g. "ws+unix://C:/tmp/relay.sock:/v1/relay/attach?target=a/b").
func splitWSUnixURL(raw string) (sockPath, reqPath string, err error) {
	rest := strings.TrimPrefix(raw, "ws+unix://")
	beforeQuery := rest
	query := ""
	if qIdx := strings.IndexByte(rest, '?'); qIdx >= 0 {
		beforeQuery = rest[:qIdx]
		query = rest[qIdx:]
	}
	idx := strings.LastIndex(beforeQuery, ":/")
	if idx <= 0 {
		return "", "", fmt.Errorf("invalid ws+unix URL %q (want ws+unix:///path/to.sock:/v1/...)", RedactURL(raw))
	}
	sockPath = beforeQuery[:idx]
	reqPath = beforeQuery[idx+1:] + query
	return sockPath, reqPath, nil
}

func (c *Client) onPeerClosed(closedPeer *Peer, closeErr error) {
	c.mu.Lock()
	if c.closed || c.peer != closedPeer || c.reconnInPrg {
		c.mu.Unlock()
		return
	}
	if c.cfg.Acceptor != nil {
		c.onPassivePeerClosedLocked(closeErr)
		c.mu.Unlock()
		return
	}
	c.reconnInPrg = true
	c.state = StateReconnecting
	c.mu.Unlock()

	go c.reconnectLoop(closeErr)
}

func (c *Client) reconnectLoop(lastErr error) {
	started := time.Now()
	for _, wait := range c.cfg.RetryBackoffs {
		if c.cfg.GracePeriod > 0 && time.Since(started) >= c.cfg.GracePeriod {
			break
		}
		c.mu.RLock()
		isClosed := c.closed
		c.mu.RUnlock()
		if isClosed {
			return
		}
		if wait > 0 {
			time.Sleep(wait)
		}

		ctx, cancel := context.WithTimeout(context.Background(), c.cfg.DialTimeout)
		peer, err := c.dialOnce(ctx)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}

		if c.cfg.OnConnect != nil {
			hookCtx, hookCancel := context.WithTimeout(context.Background(), c.cfg.DialTimeout)
			err = c.cfg.OnConnect(hookCtx, peer, true)
			hookCancel()
			if err != nil {
				_ = peer.Close()
				lastErr = err
				continue
			}
		}

		c.mu.Lock()
		c.peer = peer
		c.state = StateConnected
		c.reconnInPrg = false
		c.reconnCond.Broadcast()
		c.mu.Unlock()
		return
	}

	c.mu.Lock()
	c.peer = nil
	c.state = StateExpired
	c.reconnInPrg = false
	c.reconnCond.Broadcast()
	c.mu.Unlock()

	if c.cfg.OnExpire != nil {
		c.cfg.OnExpire(lastErr)
	}
}

func (c *Client) acquirePeer(ctx context.Context) (*Peer, error) {
	c.mu.Lock()
	for c.reconnInPrg && !c.closed {
		done := make(chan struct{})
		go func() {
			select {
			case <-ctx.Done():
				c.mu.Lock()
				c.reconnCond.Broadcast()
				c.mu.Unlock()
			case <-done:
			}
		}()
		c.reconnCond.Wait()
		close(done)
		if ctx.Err() != nil {
			c.mu.Unlock()
			return nil, protocol.NewErrnoError(protocol.ErrnoCANCELED, ctx.Err().Error())
		}
	}
	if c.closed {
		c.mu.Unlock()
		return nil, protocol.NewErrnoError(protocol.ErrnoNOTCONN, "client closed")
	}
	if c.state == StateExpired || c.peer == nil {
		c.mu.Unlock()
		return nil, protocol.NewErrnoError(protocol.ErrnoNOTCONN, "host agent disconnected (mount expired)")
	}
	peer := c.peer
	c.mu.Unlock()
	return peer, nil
}

// Call executes an RPC call, retrying across bounded reconnects if the caller supplies an idempotency key or read-only method.
func (c *Client) Call(ctx context.Context, sessionID, idemKey, method string, params any, out any) error {
	canRetry := idemKey != "" || isReadOnlyMethod(method)
	maxAttempts := 1
	if canRetry {
		maxAttempts = len(c.cfg.RetryBackoffs) + 1
	}

	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		peer, err := c.acquirePeer(ctx)
		if err != nil {
			return err
		}
		err = peer.Call(ctx, sessionID, idemKey, method, params, out)
		if err == nil {
			return nil
		}
		lastErr = err
		rpcErr := protocol.AsRPCError(err)
		if rpcErr == nil || rpcErr.Errno != protocol.ErrnoNOTCONN || !canRetry {
			return err
		}
		// Give onPeerClosed a brief moment to transition into StateReconnecting.
		time.Sleep(15 * time.Millisecond)
	}
	return lastErr
}

func (c *Client) Notify(ctx context.Context, sessionID, method string, params any) error {
	peer, err := c.acquirePeer(ctx)
	if err != nil {
		return err
	}
	return peer.Notify(ctx, sessionID, method, params)
}

func (c *Client) Close() error {
	c.mu.Lock()
	c.closed = true
	peer := c.peer
	c.peer = nil
	c.state = StateDisconnected
	if c.passiveCancel != nil {
		c.passiveCancel()
	}
	if c.graceTimer != nil {
		c.graceTimer.Stop()
	}
	c.reconnCond.Broadcast()
	c.mu.Unlock()
	if peer != nil {
		return peer.Close()
	}
	return nil
}

func isReadOnlyMethod(method string) bool {
	switch method {
	case protocol.MethodSessionPing,
		protocol.MethodSysInfo,
		protocol.MethodFSStat,
		protocol.MethodFSBatchStat,
		protocol.MethodFSListDir,
		protocol.MethodFSReadAll,
		protocol.MethodFSReadLink,
		protocol.MethodExecStatus,
		protocol.MethodExecLogs,
		protocol.MethodExecList:
		return true
	default:
		return false
	}
}
