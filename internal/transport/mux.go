package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/devlink123/fuse-box/internal/policy"
	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/gorilla/websocket"
)

// RequestHandler processes an incoming RPC call on a Peer.
type RequestHandler func(ctx context.Context, env *protocol.Envelope) (any, error)

// NotificationHandler processes an incoming fire-and-forget stream or event frame.
type NotificationHandler func(env *protocol.Envelope)

type PeerOptions struct {
	MaxInFlight         int
	SimulatedRTT        time.Duration
	RequestHandler      RequestHandler
	NotificationHandler NotificationHandler
	OnClose             func(err error)
	DeferReadLoop       bool
}

type pendingCall struct {
	ch chan *protocol.Envelope
}

// Peer is a symmetric multiplexed JSON-RPC 2.0 WebSocket endpoint.
type Peer struct {
	conn      *websocket.Conn
	opts      PeerOptions
	writeMu   sync.Mutex
	inSem     chan struct{}
	startOnce sync.Once

	nextID uint64

	pendingMu sync.Mutex
	pending   map[string]*pendingCall

	activeMu sync.Mutex
	active   map[string]context.CancelFunc

	notifCh chan *protocol.Envelope

	closeOnce sync.Once
	closedCh  chan struct{}
	closeErr  error
}

func NewPeer(conn *websocket.Conn, opts PeerOptions) *Peer {
	if opts.MaxInFlight <= 0 {
		opts.MaxInFlight = 256
	}
	p := &Peer{
		conn:     conn,
		opts:     opts,
		inSem:    make(chan struct{}, opts.MaxInFlight),
		pending:  make(map[string]*pendingCall),
		active:   make(map[string]context.CancelFunc),
		notifCh:  make(chan *protocol.Envelope, 2048),
		closedCh: make(chan struct{}),
	}
	if !opts.DeferReadLoop {
		p.Start()
	}
	return p
}

func (p *Peer) Start() {
	p.startOnce.Do(func() {
		go p.notifLoop()
		go p.readLoop()
	})
}

func (p *Peer) notifLoop() {
	for {
		select {
		case env := <-p.notifCh:
			if p.opts.NotificationHandler != nil {
				p.opts.NotificationHandler(env)
			}
		case <-p.closedCh:
			// Drain remaining queued notifications in order before exiting.
			for {
				select {
				case env := <-p.notifCh:
					if p.opts.NotificationHandler != nil {
						p.opts.NotificationHandler(env)
					}
				default:
					return
				}
			}
		}
	}
}

func (p *Peer) Done() <-chan struct{} {
	return p.closedCh
}

func (p *Peer) CloseError() error {
	<-p.closedCh
	return p.closeErr
}

func (p *Peer) Close() error {
	p.shutdown(errors.New("connection closed"))
	return nil
}

// RemoteAddr returns the peer's network address, or nil if the connection is gone.
func (p *Peer) RemoteAddr() net.Addr {
	if p == nil || p.conn == nil {
		return nil
	}
	return p.conn.RemoteAddr()
}

// RemoteIP parses the peer RemoteAddr into an IP (ignoring X-Forwarded-For).
func (p *Peer) RemoteIP() net.IP {
	addr := p.RemoteAddr()
	if addr == nil {
		return nil
	}
	return policy.IPFromRemoteAddr(addr.String())
}

func (p *Peer) shutdown(err error) {
	p.closeOnce.Do(func() {
		p.closeErr = err
		close(p.closedCh)

		p.writeMu.Lock()
		_ = p.conn.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
			time.Now().Add(500*time.Millisecond),
		)
		_ = p.conn.Close()
		p.writeMu.Unlock()

		p.activeMu.Lock()
		for _, cancel := range p.active {
			cancel()
		}
		p.active = make(map[string]context.CancelFunc)
		p.activeMu.Unlock()

		p.pendingMu.Lock()
		for id, pc := range p.pending {
			delete(p.pending, id)
			pc.ch <- &protocol.Envelope{
				JSONRPC: protocol.JSONRPCVersion,
				ID:      id,
				Error:   protocol.NewErrnoError(protocol.ErrnoNOTCONN, err.Error()),
			}
		}
		p.pendingMu.Unlock()

		if p.opts.OnClose != nil {
			p.opts.OnClose(err)
		}
	})
}

func (p *Peer) sendEnvelope(env *protocol.Envelope) error {
	select {
	case <-p.closedCh:
		return protocol.NewErrnoError(protocol.ErrnoNOTCONN, "tunnel closed")
	default:
	}

	if p.opts.SimulatedRTT > 0 {
		time.Sleep(p.opts.SimulatedRTT / 2)
	}

	raw, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("marshal envelope: %w", err)
	}

	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if err := p.conn.WriteMessage(websocket.TextMessage, raw); err != nil {
		go p.shutdown(err)
		return protocol.NewErrnoError(protocol.ErrnoNOTCONN, err.Error())
	}
	return nil
}

// Notify sends a stream or event frame without waiting for a response.
func (p *Peer) Notify(ctx context.Context, sessionID, method string, params any) error {
	select {
	case <-ctx.Done():
		return protocol.NewErrnoError(protocol.ErrnoCANCELED, ctx.Err().Error())
	case <-p.closedCh:
		return protocol.NewErrnoError(protocol.ErrnoNOTCONN, "tunnel closed")
	default:
	}

	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		rawParams = b
	}

	return p.sendEnvelope(&protocol.Envelope{
		JSONRPC:   protocol.JSONRPCVersion,
		Method:    method,
		SessionID: sessionID,
		Params:    rawParams,
	})
}

// Call executes a multiplexed RPC request and decodes the response into out.
func (p *Peer) Call(ctx context.Context, sessionID, idemKey, method string, params any, out any) error {
	select {
	case p.inSem <- struct{}{}:
		defer func() { <-p.inSem }()
	case <-ctx.Done():
		return protocol.NewErrnoError(protocol.ErrnoCANCELED, ctx.Err().Error())
	case <-p.closedCh:
		return protocol.NewErrnoError(protocol.ErrnoNOTCONN, "tunnel closed")
	}

	reqID := "r-" + strconv.FormatUint(atomic.AddUint64(&p.nextID, 1), 10)
	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		rawParams = b
	}

	pc := &pendingCall{ch: make(chan *protocol.Envelope, 1)}
	p.pendingMu.Lock()
	select {
	case <-p.closedCh:
		p.pendingMu.Unlock()
		return protocol.NewErrnoError(protocol.ErrnoNOTCONN, "tunnel closed")
	default:
		p.pending[reqID] = pc
	}
	p.pendingMu.Unlock()

	err := p.sendEnvelope(&protocol.Envelope{
		JSONRPC:        protocol.JSONRPCVersion,
		ID:             reqID,
		Method:         method,
		SessionID:      sessionID,
		IdempotencyKey: idemKey,
		Params:         rawParams,
	})
	if err != nil {
		p.pendingMu.Lock()
		delete(p.pending, reqID)
		p.pendingMu.Unlock()
		return err
	}

	select {
	case resp := <-pc.ch:
		if resp.Error != nil {
			return resp.Error
		}
		if out != nil && len(resp.Result) > 0 {
			if err := json.Unmarshal(resp.Result, out); err != nil {
				return fmt.Errorf("unmarshal result for %s: %w", method, err)
			}
		}
		return nil
	case <-ctx.Done():
		p.pendingMu.Lock()
		delete(p.pending, reqID)
		p.pendingMu.Unlock()
		// Best-effort cancellation frame to abort remote work / kill process tree.
		_ = p.Notify(context.Background(), sessionID, protocol.MethodCancel, protocol.CancelParams{TargetID: reqID})
		return protocol.NewErrnoError(protocol.ErrnoCANCELED, ctx.Err().Error())
	}
}

func (p *Peer) readLoop() {
	for {
		_, data, err := p.conn.ReadMessage()
		if err != nil {
			p.shutdown(err)
			return
		}
		if p.opts.SimulatedRTT > 0 {
			time.Sleep(p.opts.SimulatedRTT / 2)
		}

		var env protocol.Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			continue
		}

		// Response frame.
		if env.Method == "" && env.ID != "" {
			p.pendingMu.Lock()
			pc, ok := p.pending[env.ID]
			if ok {
				delete(p.pending, env.ID)
			}
			p.pendingMu.Unlock()
			if ok {
				pc.ch <- &env
			}
			continue
		}

		// Cancellation notification.
		if env.Method == protocol.MethodCancel {
			var cp protocol.CancelParams
			if err := json.Unmarshal(env.Params, &cp); err == nil && cp.TargetID != "" {
				p.activeMu.Lock()
				cancel, ok := p.active[cp.TargetID]
				p.activeMu.Unlock()
				if ok {
					cancel()
				}
			}
			continue
		}

		// Ordered stream/event notification frame.
		if env.ID == "" {
			if p.opts.NotificationHandler != nil {
				envCopy := env
				select {
				case p.notifCh <- &envCopy:
				case <-p.closedCh:
				}
			}
			continue
		}

		// Incoming RPC request.
		envCopy := env
		go p.handleIncomingRequest(&envCopy)
	}
}

func (p *Peer) handleIncomingRequest(env *protocol.Envelope) {
	if p.opts.RequestHandler == nil {
		_ = p.sendEnvelope(&protocol.Envelope{
			JSONRPC: protocol.JSONRPCVersion,
			ID:      env.ID,
			Error:   protocol.NewErrnoError(protocol.ErrnoNOTSUP, "no handler registered"),
		})
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	p.activeMu.Lock()
	p.active[env.ID] = cancel
	p.activeMu.Unlock()

	defer func() {
		cancel()
		p.activeMu.Lock()
		delete(p.active, env.ID)
		p.activeMu.Unlock()
	}()

	res, err := p.opts.RequestHandler(ctx, env)
	resp := &protocol.Envelope{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      env.ID,
	}
	if err != nil {
		resp.Error = protocol.AsRPCError(err)
	} else if res != nil {
		b, mErr := json.Marshal(res)
		if mErr != nil {
			resp.Error = protocol.NewErrnoError(protocol.ErrnoIO, mErr.Error())
		} else {
			resp.Result = b
		}
	} else {
		resp.Result = json.RawMessage(`{}`)
	}
	_ = p.sendEnvelope(resp)
}
