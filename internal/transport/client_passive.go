package transport

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/gorilla/websocket"
)

const defaultPassiveGrace = 60 * time.Second

func (c *Client) logf(format string, args ...any) {
	if c.cfg.Logf != nil {
		c.cfg.Logf(format, args...)
	}
}

func (c *Client) passiveGrace() time.Duration {
	if c.cfg.GracePeriod > 0 {
		return c.cfg.GracePeriod
	}
	return defaultPassiveGrace
}

func (c *Client) newPeerFromConn(conn *websocket.Conn) *Peer {
	// Defer the read loop until after `peer` is assigned so OnClose cannot race the
	// local variable write (same pattern as Server.accept).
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
	return peer
}

// connectPassive starts the accept loop and blocks until the first agent connection completes
// OnConnect (or ctx is cancelled).
func (c *Client) connectPassive(ctx context.Context) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return protocol.NewErrnoError(protocol.ErrnoNOTCONN, "client closed")
	}
	if c.passiveCancel != nil {
		c.mu.Unlock()
		return fmt.Errorf("client already connected")
	}
	loopCtx, cancel := context.WithCancel(context.Background())
	c.passiveCancel = cancel
	c.mu.Unlock()

	first := make(chan struct{})
	loopDone := make(chan error, 1)
	go func() { loopDone <- c.acceptLoop(loopCtx, first) }()

	select {
	case <-first:
		return nil
	case err := <-loopDone:
		if err == nil {
			err = ErrListenerClosed
		}
		return protocol.NewErrnoError(protocol.ErrnoNOTCONN, fmt.Sprintf("waiting for fusebox-agent: %v", err))
	case <-ctx.Done():
		cancel()
		return protocol.NewErrnoError(protocol.ErrnoCANCELED, fmt.Sprintf("waiting for fusebox-agent: %v", ctx.Err()))
	}
}

func (c *Client) acceptLoop(ctx context.Context, first chan struct{}) error {
	connectedOnce := false
	for {
		conn, err := c.cfg.Acceptor.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, ErrListenerClosed) {
				return err
			}
			c.logf("accept agent connection: %v", err)
			continue
		}
		peer := c.newPeerFromConn(conn)
		if c.cfg.OnConnect != nil {
			hookCtx, cancel := context.WithTimeout(ctx, c.cfg.DialTimeout)
			err = c.cfg.OnConnect(hookCtx, peer, connectedOnce)
			cancel()
			if err != nil {
				_ = peer.Close()
				if ctx.Err() != nil {
					return ctx.Err()
				}
				c.logf("agent session setup failed: %v", err)
				continue
			}
		}

		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			_ = peer.Close()
			return nil
		}
		old := c.peer
		c.peer = peer
		c.state = StateConnected
		c.reconnInPrg = false
		c.graceGen++
		if c.graceTimer != nil {
			c.graceTimer.Stop()
			c.graceTimer = nil
		}
		c.reconnCond.Broadcast()
		c.mu.Unlock()

		if old != nil && old != peer {
			// Takeover: c.peer no longer points at old, so its OnClose is ignored.
			_ = old.Close()
		}
		// The new peer may have died during OnConnect; its OnClose was ignored then.
		select {
		case <-peer.Done():
			c.onPeerClosed(peer, peer.CloseError())
		default:
		}
		if connectedOnce {
			c.logf("fusebox-agent reconnected; session resumed")
		} else {
			close(first)
		}
		connectedOnce = true
	}
}

// onPassivePeerClosedLocked runs with c.mu held when the active passive peer drops.
func (c *Client) onPassivePeerClosedLocked(closeErr error) {
	c.peer = nil
	c.state = StateReconnecting
	c.reconnInPrg = true
	c.graceGen++
	gen := c.graceGen
	if c.graceTimer != nil {
		c.graceTimer.Stop()
	}
	grace := c.passiveGrace()
	c.logf("fusebox-agent disconnected (%v); waiting up to %s for it to reconnect", closeErr, grace)
	c.graceTimer = time.AfterFunc(grace, func() {
		c.mu.Lock()
		if c.closed || c.graceGen != gen || c.state != StateReconnecting {
			c.mu.Unlock()
			return
		}
		c.peer = nil
		c.state = StateExpired
		c.reconnInPrg = false
		c.graceTimer = nil
		c.reconnCond.Broadcast()
		c.mu.Unlock()
		c.logf("fusebox-agent did not reconnect within %s; mount expired until it reconnects", grace)
		if c.cfg.OnExpire != nil {
			c.cfg.OnExpire(closeErr)
		}
	})
}
