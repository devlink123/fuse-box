package transport

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devlink123/fuse-box/internal/protocol"
)

func TestMultiplexingCancelAndSimulatedRTT(t *testing.T) {
	var cancelObserved atomic.Bool

	srv := NewServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		AuthToken:  "secret-token-123",
		OnPeer: func(peer *Peer, _ *http.Request) {
			SetPeerHandlers(peer, func(ctx context.Context, env *protocol.Envelope) (any, error) {
				switch env.Method {
				case "slow.op":
					select {
					case <-ctx.Done():
						cancelObserved.Store(true)
						return nil, ctx.Err()
					case <-time.After(2 * time.Second):
						return map[string]string{"status": "done"}, nil
					}
				case protocol.MethodSessionPing:
					return protocol.PingResponse{SentAtNs: 42, HostTimeNs: 99}, nil
				default:
					return nil, protocol.NewErrnoError(protocol.ErrnoNOTSUP, env.Method)
				}
			}, nil)
		},
	})
	addr, err := srv.Start()
	if err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer srv.Close()

	// Verify unauthorized token is rejected.
	badClient := NewClient(ClientConfig{
		URL:       "ws://" + addr + protocol.TunnelPath,
		AuthToken: "wrong-token",
	})
	if err := badClient.Connect(context.Background()); err == nil {
		t.Fatalf("expected unauthorized error")
	}

	client := NewClient(ClientConfig{
		URL:          "ws://" + addr + protocol.TunnelPath,
		AuthToken:    "secret-token-123",
		SimulatedRTT: 40 * time.Millisecond,
	})
	if err := client.Connect(context.Background()); err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer client.Close()

	// Start a slow call and verify fast ping calls still complete concurrently over the same WebSocket.
	slowCtx, slowCancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer slowCancel()
	slowDone := make(chan error, 1)
	go func() {
		slowDone <- client.Call(slowCtx, "s1", "", "slow.op", nil, nil)
	}()

	start := time.Now()
	var pingResp protocol.PingResponse
	if err := client.Call(context.Background(), "s1", "", protocol.MethodSessionPing, protocol.PingRequest{SentAtNs: 42}, &pingResp); err != nil {
		t.Fatalf("ping failed while slow.op in flight: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed < 35*time.Millisecond {
		t.Fatalf("expected simulated RTT >= 35ms, got %v", elapsed)
	}
	if pingResp.HostTimeNs != 99 {
		t.Fatalf("unexpected ping response: %+v", pingResp)
	}

	if err := <-slowDone; err == nil {
		t.Fatalf("expected slow.op to be cancelled")
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for !cancelObserved.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !cancelObserved.Load() {
		t.Fatalf("server handler did not observe rpc.cancel")
	}
}

func TestReconnectAndExpiry(t *testing.T) {
	var reconnectCount atomic.Int32
	var expired atomic.Bool

	srv := NewServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		OnPeer: func(peer *Peer, _ *http.Request) {
			SetPeerHandlers(peer, func(_ context.Context, _ *protocol.Envelope) (any, error) {
				return protocol.PingResponse{HostTimeNs: 1}, nil
			}, nil)
		},
	})
	addr, err := srv.Start()
	if err != nil {
		t.Fatalf("start: %v", err)
	}

	client := NewClient(ClientConfig{
		URL:           "ws://" + addr + protocol.TunnelPath,
		RetryBackoffs: []time.Duration{20 * time.Millisecond, 40 * time.Millisecond},
		DialTimeout:   200 * time.Millisecond,
		OnConnect: func(_ context.Context, _ *Peer, isReconnect bool) error {
			if isReconnect {
				reconnectCount.Add(1)
			}
			return nil
		},
		OnExpire: func(_ error) {
			expired.Store(true)
		},
	})
	if err := client.Connect(context.Background()); err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer client.Close()

	// Shut down server completely so bounded retries exhaust and mount transitions to StateExpired.
	_ = srv.Close()

	// Windows CI can take well over 1s to surface a localhost WebSocket close:
	// Peer.shutdown may block up to 500ms writing a close frame, and the client
	// readLoop must observe that close before reconnect/expiry even starts.
	// The two test redials (20ms+40ms backoff, 200ms dial timeout each) only
	// begin after that. A 1s wait left the client in StateConnected on main.
	deadline := time.Now().Add(10 * time.Second)
	for !expired.Load() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !expired.Load() || client.State() != StateExpired {
		t.Fatalf("expected client to enter StateExpired, got %s expired=%v", client.State(), expired.Load())
	}

	// Fast-fail check: calls on expired mount return ENOTCONN immediately.
	err = client.Call(context.Background(), "s1", "", protocol.MethodFSStat, protocol.StatRequest{Path: "/a"}, nil)
	rpcErr := protocol.AsRPCError(err)
	if rpcErr == nil || rpcErr.Errno != protocol.ErrnoNOTCONN {
		t.Fatalf("expected ENOTCONN on expired mount, got %v", err)
	}
	_ = reconnectCount.Load()
}

func TestTunnelSourceFilterAndTokenStillRequired(t *testing.T) {
	srv := NewServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		AuthToken:  "lan-token",
	})
	req := httptest.NewRequest(http.MethodGet, protocol.TunnelPath, nil)
	req.RemoteAddr = "8.8.8.8:4444"
	if srv.sourceAllowed(req) {
		t.Fatal("public internet source must be denied by default")
	}
	req.RemoteAddr = "10.8.0.2:4444"
	if !srv.sourceAllowed(req) {
		t.Fatal("RFC1918 source must be allowed by default")
	}
	req.RemoteAddr = "100.64.0.10:8765"
	if !srv.sourceAllowed(req) {
		t.Fatal("100.64.0.0/10 overlay source must be allowed by default")
	}
	req.RemoteAddr = "127.0.0.1:9"
	if !srv.sourceAllowed(req) {
		t.Fatal("loopback source must be allowed by default")
	}

	addr, err := srv.Start()
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer srv.Close()

	noTok := NewClient(ClientConfig{
		URL:       "ws://" + addr + protocol.TunnelPath,
		AuthToken: "",
	})
	if err := noTok.Connect(context.Background()); err == nil {
		t.Fatal("expected missing token to be rejected")
	}

	denySrv := NewServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		AuthToken:  "lan-token",
		AllowSource: func(_ *http.Request) bool {
			return false
		},
	})
	denyAddr, err := denySrv.Start()
	if err != nil {
		t.Fatalf("start deny server: %v", err)
	}
	defer denySrv.Close()
	denied := NewClient(ClientConfig{
		URL:       "ws://" + denyAddr + protocol.TunnelPath,
		AuthToken: "lan-token",
	})
	if err := denied.Connect(context.Background()); err == nil {
		t.Fatal("expected valid token from a disallowed source to be rejected")
	}
}
