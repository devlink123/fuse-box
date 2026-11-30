package transport

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/gorilla/websocket"
)

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", msg)
}

func dialRawRelayAgent(t *testing.T, agentAddr, device, workspace, token string) (*Peer, *http.Response, error) {
	t.Helper()
	hdr := http.Header{}
	if token != "" {
		hdr.Set("Authorization", "Bearer "+token)
	}
	if device != "" {
		hdr.Set("X-Fusebox-Device", device)
	}
	if workspace != "" {
		hdr.Set("X-Fusebox-Workspace", workspace)
	}
	dialer := websocket.Dialer{
		Subprotocols:     []string{protocol.Subprotocol},
		HandshakeTimeout: 5 * time.Second,
	}
	conn, resp, err := dialer.Dial("ws://"+agentAddr+protocol.RelayAgentPath, hdr)
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return nil, resp, err
	}
	return NewPeer(conn, PeerOptions{DeferReadLoop: true}), resp, nil
}

func TestRelayNonLoopbackAttachRefused(t *testing.T) {
	if _, err := NewRelay(RelayConfig{
		AgentListenAddr:  "127.0.0.1:0",
		AttachListenAddr: "0.0.0.0:8766",
		AuthToken:        "tok",
	}); err == nil {
		t.Fatalf("expected non-loopback attach address to be refused")
	}

	r, err := NewRelay(RelayConfig{
		AgentListenAddr:        "127.0.0.1:0",
		AttachListenAddr:       "0.0.0.0:0",
		AllowNonLoopbackAttach: true,
		AuthToken:              "tok",
	})
	if err != nil {
		t.Fatalf("expected explicit AllowNonLoopbackAttach to succeed: %v", err)
	}
	_ = r.Close()
}

func TestRelayPerDeviceAuthAndPortIsolation(t *testing.T) {
	r, err := NewRelay(RelayConfig{
		AgentListenAddr:  "127.0.0.1:0",
		AttachListenAddr: "127.0.0.1:0",
		AttachToken:      "attach-secret",
		DeviceTokens: map[string]string{
			"macbook":       "mac-tok",
			"win-pc/repo-b": "win-repo-b-tok",
		},
		PingInterval: -1,
	})
	if err != nil {
		t.Fatalf("NewRelay: %v", err)
	}
	agentAddr, attachAddr, err := r.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	// Port isolation: attach & list must NOT be served on the public agent port.
	for _, p := range []string{protocol.RelayListPath, protocol.RelayAttachPath + "?target=macbook/repo-a"} {
		resp, err := http.Get("http://" + agentAddr + p)
		if err != nil {
			t.Fatalf("GET agent port %s: %v", p, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 on agent port for %s, got %d", p, resp.StatusCode)
		}
	}

	// Wrong token rejected.
	if _, rResp, err := dialRawRelayAgent(t, agentAddr, "macbook", "repo-a", "wrong"); err == nil || rResp == nil || rResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong device token, got resp=%v err=%v", rResp, err)
	}
	// Unknown device rejected when AuthToken fallback is empty.
	if _, rResp, err := dialRawRelayAgent(t, agentAddr, "unknown", "repo", "attach-secret"); err == nil || rResp == nil || rResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unknown device using attach token, got resp=%v err=%v", rResp, err)
	}

	// Valid device token & per-target token succeed.
	p1, _, err := dialRawRelayAgent(t, agentAddr, "macbook", "repo-a", "mac-tok")
	if err != nil {
		t.Fatalf("dial macbook/repo-a: %v", err)
	}
	p1.Start()
	defer p1.Close()

	p2, _, err := dialRawRelayAgent(t, agentAddr, "win-pc", "repo-b", "win-repo-b-tok")
	if err != nil {
		t.Fatalf("dial win-pc/repo-b: %v", err)
	}
	p2.Start()
	defer p2.Close()

	// /v1/relay/list and /v1/relay/attach require AttachToken (device token rejected).
	reqBad, _ := http.NewRequest(http.MethodGet, "http://"+attachAddr+protocol.RelayListPath, nil)
	reqBad.Header.Set("Authorization", "Bearer mac-tok")
	respBad, err := http.DefaultClient.Do(reqBad)
	if err != nil {
		t.Fatalf("GET list bad token: %v", err)
	}
	_ = respBad.Body.Close()
	if respBad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for device token on list endpoint, got %d", respBad.StatusCode)
	}
	cliBadAttach := NewClient(ClientConfig{
		URL:       "ws://" + attachAddr + protocol.RelayAttachPath + "?target=macbook/repo-a",
		AuthToken: "mac-tok",
	})
	if err := cliBadAttach.Connect(context.Background()); !strings.Contains(fmtErr(err), "EACCES") {
		t.Fatalf("expected EACCES for device token on attach endpoint, got %v", err)
	}

	reqOK, _ := http.NewRequest(http.MethodGet, "http://"+attachAddr+protocol.RelayListPath, nil)
	reqOK.Header.Set("Authorization", "Bearer attach-secret")
	respOK, err := http.DefaultClient.Do(reqOK)
	if err != nil {
		t.Fatalf("GET list ok: %v", err)
	}
	defer respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on list, got %d", respOK.StatusCode)
	}
	var list []RelayTargetStatus
	if err := json.NewDecoder(respOK.Body).Decode(&list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(list) != 2 || list[0].Target != "macbook/repo-a" || list[1].Target != "win-pc/repo-b" {
		t.Fatalf("unexpected list: %+v", list)
	}
}

func TestRelayMultiSessionConcurrentIDCollisionAndCancel(t *testing.T) {
	r, err := NewRelay(RelayConfig{
		AgentListenAddr:  "127.0.0.1:0",
		AttachListenAddr: "127.0.0.1:0",
		AuthToken:        "shared-secret",
		PingInterval:     -1,
	})
	if err != nil {
		t.Fatalf("NewRelay: %v", err)
	}
	agentAddr, attachAddr, err := r.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	agPeer, _, err := dialRawRelayAgent(t, agentAddr, "dev1", "repo1", "shared-secret")
	if err != nil {
		t.Fatalf("dial agent: %v", err)
	}
	var cancelledA atomic.Bool
	var cancelledB atomic.Bool
	blockStarted := make(chan string, 2)
	releaseBlock := make(chan struct{})

	SetPeerHandlers(agPeer, func(ctx context.Context, env *protocol.Envelope) (any, error) {
		switch env.Method {
		case "echo":
			// Also emit a session-scoped notification back to verify routing.
			_ = agPeer.Notify(ctx, env.SessionID, "stream.note", map[string]string{"owner": env.SessionID})
			return map[string]string{"sid": env.SessionID, "id": env.ID}, nil
		case "block":
			blockStarted <- env.SessionID
			select {
			case <-ctx.Done():
				if env.SessionID == "sess-A" {
					cancelledA.Store(true)
				} else if env.SessionID == "sess-B" {
					cancelledB.Store(true)
				}
				return nil, protocol.NewErrnoError(protocol.ErrnoCANCELED, "cancelled")
			case <-releaseBlock:
				return map[string]string{"sid": env.SessionID, "done": "ok"}, nil
			}
		default:
			return map[string]bool{"ok": true}, nil
		}
	}, nil)
	agPeer.Start()
	defer agPeer.Close()

	var mu sync.Mutex
	notesA := []string{}
	notesB := []string{}

	attachURL := "ws://" + attachAddr + protocol.RelayAttachPath + "?target=dev1/repo1"
	cliA := NewClient(ClientConfig{
		URL:       attachURL,
		AuthToken: "shared-secret",
		NotificationHandler: func(env *protocol.Envelope) {
			var m map[string]string
			_ = json.Unmarshal(env.Params, &m)
			mu.Lock()
			notesA = append(notesA, m["owner"])
			mu.Unlock()
		},
	})
	cliB := NewClient(ClientConfig{
		URL:       attachURL,
		AuthToken: "shared-secret",
		NotificationHandler: func(env *protocol.Envelope) {
			var m map[string]string
			_ = json.Unmarshal(env.Params, &m)
			mu.Lock()
			notesB = append(notesB, m["owner"])
			mu.Unlock()
		},
	})
	if err := cliA.Connect(context.Background()); err != nil {
		t.Fatalf("cliA connect: %v", err)
	}
	defer cliA.Close()
	if err := cliB.Connect(context.Background()); err != nil {
		t.Fatalf("cliB connect: %v", err)
	}
	defer cliB.Close()

	// Both clients start with request ID "r-1" -> fire 20 concurrent calls each.
	var wg sync.WaitGroup
	errs := make(chan error, 40)
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			var res map[string]string
			if err := cliA.Call(context.Background(), "sess-A", "", "echo", nil, &res); err != nil {
				errs <- err
				return
			}
			if res["sid"] != "sess-A" {
				errs <- errors.New("cliA got cross-talk response: " + res["sid"])
			}
		}()
		go func() {
			defer wg.Done()
			var res map[string]string
			if err := cliB.Call(context.Background(), "sess-B", "", "echo", nil, &res); err != nil {
				errs <- err
				return
			}
			if res["sid"] != "sess-B" {
				errs <- errors.New("cliB got cross-talk response: " + res["sid"])
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent echo error: %v", e)
	}

	waitUntil(t, 2*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(notesA) == 20 && len(notesB) == 20
	}, "all 20 notifications per session")
	mu.Lock()
	for _, owner := range notesA {
		if owner != "sess-A" {
			t.Fatalf("cliA received notification belonging to %q", owner)
		}
	}
	for _, owner := range notesB {
		if owner != "sess-B" {
			t.Fatalf("cliB received notification belonging to %q", owner)
		}
	}
	mu.Unlock()

	// Verify rpc.cancel rewriting: cancel cliA's blocked call while cliB's blocked call stays alive.
	ctxA, cancelA := context.WithCancel(context.Background())
	doneA := make(chan error, 1)
	doneB := make(chan error, 1)
	go func() {
		var out map[string]string
		doneA <- cliA.Call(ctxA, "sess-A", "", "block", nil, &out)
	}()
	go func() {
		var out map[string]string
		doneB <- cliB.Call(context.Background(), "sess-B", "", "block", nil, &out)
	}()
	<-blockStarted
	<-blockStarted

	cancelA()
	waitUntil(t, 2*time.Second, cancelledA.Load, "agent handler for sess-A to observe rpc.cancel")
	if err := <-doneA; err == nil {
		t.Fatalf("expected cliA call to fail after cancel")
	}
	if cancelledB.Load() {
		t.Fatalf("cliB handler was erroneously cancelled by cliA's rpc.cancel")
	}
	close(releaseBlock)
	if err := <-doneB; err != nil {
		t.Fatalf("expected cliB blocked call to succeed after release, got %v", err)
	}
}

func TestRelaySessionHijackRejected(t *testing.T) {
	r, err := NewRelay(RelayConfig{
		AgentListenAddr:  "127.0.0.1:0",
		AttachListenAddr: "127.0.0.1:0",
		AuthToken:        "tok",
		PingInterval:     -1,
	})
	if err != nil {
		t.Fatalf("NewRelay: %v", err)
	}
	agentAddr, attachAddr, err := r.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	agPeer, _, err := dialRawRelayAgent(t, agentAddr, "dev", "ws", "tok")
	if err != nil {
		t.Fatalf("dial agent: %v", err)
	}
	SetPeerHandlers(agPeer, func(ctx context.Context, env *protocol.Envelope) (any, error) {
		return map[string]bool{"ok": true}, nil
	}, nil)
	agPeer.Start()
	defer agPeer.Close()

	attachURL := "ws://" + attachAddr + protocol.RelayAttachPath + "?target=dev/ws"
	cliA := NewClient(ClientConfig{URL: attachURL, AuthToken: "tok"})
	cliB := NewClient(ClientConfig{URL: attachURL, AuthToken: "tok"})
	if err := cliA.Connect(context.Background()); err != nil {
		t.Fatalf("cliA connect: %v", err)
	}
	defer cliA.Close()
	if err := cliB.Connect(context.Background()); err != nil {
		t.Fatalf("cliB connect: %v", err)
	}
	defer cliB.Close()

	var okResp map[string]bool
	if err := cliA.Call(context.Background(), "sess-victim", "", protocol.MethodSessionOpen, protocol.SessionOpenRequest{SessionID: "sess-victim"}, &okResp); err != nil {
		t.Fatalf("cliA session.open: %v", err)
	}

	// Attempt 1: cliB sends request with victim's envelope session_id.
	err = cliB.Call(context.Background(), "sess-victim", "", "fs.stat", nil, &okResp)
	if !strings.Contains(fmtErr(err), "EACCES") {
		t.Fatalf("expected EACCES on envelope session hijack, got %v", err)
	}

	// Attempt 2: cliB uses its own envelope session_id but targets victim in session.close params.
	err = cliB.Call(context.Background(), "sess-attacker", "", protocol.MethodSessionClose, protocol.SessionCloseRequest{SessionID: "sess-victim"}, &okResp)
	if !strings.Contains(fmtErr(err), "EACCES") {
		t.Fatalf("expected EACCES on params.session_id mismatch hijack, got %v", err)
	}

	// Attempt 3: cliA binds the implicit "default" session via empty session_id; cliB cannot hijack it with "".
	if err := cliA.Call(context.Background(), "", "", protocol.MethodSessionOpen, protocol.SessionOpenRequest{}, &okResp); err != nil {
		t.Fatalf("cliA default session.open: %v", err)
	}
	err = cliB.Call(context.Background(), "", "", protocol.MethodSessionClose, protocol.SessionCloseRequest{}, &okResp)
	if !strings.Contains(fmtErr(err), "EACCES") {
		t.Fatalf("expected EACCES on empty session_id default-session hijack, got %v", err)
	}
}

func fmtErr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestRelayDisconnectGraceReconnectAndExpiry(t *testing.T) {
	r, err := NewRelay(RelayConfig{
		AgentListenAddr:  "127.0.0.1:0",
		AttachListenAddr: "127.0.0.1:0",
		AuthToken:        "tok",
		GracePeriod:      400 * time.Millisecond,
		PingInterval:     -1,
	})
	if err != nil {
		t.Fatalf("NewRelay: %v", err)
	}
	agentAddr, attachAddr, err := r.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	dialAgent := func() *Peer {
		p, _, err := dialRawRelayAgent(t, agentAddr, "pc", "repo", "tok")
		if err != nil {
			t.Fatalf("dial agent: %v", err)
		}
		SetPeerHandlers(p, func(ctx context.Context, env *protocol.Envelope) (any, error) {
			return map[string]string{"pong": "ok"}, nil
		}, nil)
		p.Start()
		return p
	}

	ag1 := dialAgent()

	var reconnects atomic.Int32
	attachURL := "ws://" + attachAddr + protocol.RelayAttachPath + "?target=pc/repo"
	cli := NewClient(ClientConfig{
		URL:           attachURL,
		AuthToken:     "tok",
		RetryBackoffs: []time.Duration{20 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond, 200 * time.Millisecond},
		OnConnect: func(ctx context.Context, peer *Peer, isReconnect bool) error {
			if isReconnect {
				reconnects.Add(1)
			}
			return nil
		},
	})
	if err := cli.Connect(context.Background()); err != nil {
		t.Fatalf("cli connect: %v", err)
	}
	defer cli.Close()

	// Drop agent 1 -> slot should switch to "reconnecting".
	_ = ag1.Close()
	waitUntil(t, 2*time.Second, func() bool {
		list := r.ListTargets()
		return len(list) == 1 && list[0].State == "reconnecting"
	}, "target to enter reconnecting state")

	// Reconnect agent within grace period -> client should auto-reconnect with isReconnect=true.
	ag2 := dialAgent()
	waitUntil(t, 3*time.Second, func() bool {
		return reconnects.Load() >= 1 && cli.State() == StateConnected
	}, "sandbox client to auto-reconnect after agent returns")

	var res map[string]string
	if err := cli.Call(context.Background(), "sess-1", "", "ping", nil, &res); err != nil || res["pong"] != "ok" {
		t.Fatalf("RPC after reconnect failed: res=%v err=%v", res, err)
	}

	// Now drop agent permanently and wait for grace expiry to remove the target.
	_ = ag2.Close()
	waitUntil(t, 2*time.Second, func() bool {
		return len(r.ListTargets()) == 0
	}, "target removal after grace expiry")
}

func TestRelayTakeoverClosesOldAgentAndResetsSandboxes(t *testing.T) {
	r, err := NewRelay(RelayConfig{
		AgentListenAddr:  "127.0.0.1:0",
		AttachListenAddr: "127.0.0.1:0",
		AuthToken:        "tok",
		PingInterval:     -1,
	})
	if err != nil {
		t.Fatalf("NewRelay: %v", err)
	}
	agentAddr, attachAddr, err := r.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	dialTaggedAgent := func(tag string) *Peer {
		p, _, err := dialRawRelayAgent(t, agentAddr, "pc", "repo", "tok")
		if err != nil {
			t.Fatalf("dial agent %s: %v", tag, err)
		}
		SetPeerHandlers(p, func(ctx context.Context, env *protocol.Envelope) (any, error) {
			return map[string]string{"agent": tag}, nil
		}, nil)
		p.Start()
		return p
	}

	ag1 := dialTaggedAgent("v1")
	defer ag1.Close()

	// Use RetryBackoffs[0] == 0 and run session.open inside OnConnect to catch any takeover race
	// where stale t.sessions entries would otherwise cause EACCES on immediate reconnect.
	var reconnects atomic.Int32
	cli := NewClient(ClientConfig{
		URL:           "ws://" + attachAddr + protocol.RelayAttachPath + "?target=pc/repo",
		AuthToken:     "tok",
		RetryBackoffs: []time.Duration{0, 20 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond},
		OnConnect: func(ctx context.Context, peer *Peer, isReconnect bool) error {
			var openResp map[string]string
			if err := peer.Call(ctx, "s1", "", protocol.MethodSessionOpen, protocol.SessionOpenRequest{SessionID: "s1"}, &openResp); err != nil {
				return err
			}
			if isReconnect {
				reconnects.Add(1)
			}
			return nil
		},
	})
	if err := cli.Connect(context.Background()); err != nil {
		t.Fatalf("cli connect: %v", err)
	}
	defer cli.Close()

	var res map[string]string
	if err := cli.Call(context.Background(), "s1", "", "who", nil, &res); err != nil || res["agent"] != "v1" {
		t.Fatalf("before takeover: res=%v err=%v", res, err)
	}

	// Newer agent takes over the same target while ag1 is still open.
	ag2 := dialTaggedAgent("v2")
	defer ag2.Close()

	// Old agent must be closed, and sandbox must reconnect & trigger OnConnect(isReconnect=true).
	select {
	case <-ag1.Done():
	case <-time.After(2 * time.Second):
		t.Fatalf("old agent was not closed on takeover")
	}
	waitUntil(t, 3*time.Second, func() bool {
		return reconnects.Load() >= 1 && cli.State() == StateConnected
	}, "sandbox to reconnect after takeover")

	res = nil
	if err := cli.Call(context.Background(), "s1", "", "who", nil, &res); err != nil || res["agent"] != "v2" {
		t.Fatalf("after takeover: res=%v err=%v", res, err)
	}
}

func TestRelayUnixAttachSocket(t *testing.T) {
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "relay.sock")

	r, err := NewRelay(RelayConfig{
		AgentListenAddr:  "127.0.0.1:0",
		AttachListenAddr: "unix://" + sockPath,
		AuthToken:        "tok",
		PingInterval:     -1,
	})
	if err != nil {
		t.Fatalf("NewRelay unix: %v", err)
	}
	agentAddr, _, err := r.Start()
	if err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("unix socket not available in this Windows test environment: %v", err)
		}
		t.Fatalf("Start unix: %v", err)
	}
	defer r.Close()

	if runtime.GOOS != "windows" {
		fi, err := os.Stat(sockPath)
		if err != nil {
			t.Fatalf("stat sock: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 unix socket perms, got %04o", fi.Mode().Perm())
		}
	}

	agPeer, _, err := dialRawRelayAgent(t, agentAddr, "u-dev", "u-ws", "tok")
	if err != nil {
		t.Fatalf("dial agent: %v", err)
	}
	SetPeerHandlers(agPeer, func(ctx context.Context, env *protocol.Envelope) (any, error) {
		return map[string]string{"via": "unix"}, nil
	}, nil)
	agPeer.Start()
	defer agPeer.Close()

	cli := NewClient(ClientConfig{
		URL:       "ws+unix://" + sockPath + ":" + protocol.RelayAttachPath + "?target=u-dev/u-ws",
		AuthToken: "tok",
	})
	if err := cli.Connect(context.Background()); err != nil {
		t.Fatalf("ws+unix connect: %v", err)
	}
	defer cli.Close()

	var res map[string]string
	if err := cli.Call(context.Background(), "s-u", "", "ping", nil, &res); err != nil || res["via"] != "unix" {
		t.Fatalf("ws+unix RPC failed: res=%v err=%v", res, err)
	}

	// Starting a second relay on the same live Unix socket path must fail instead of clobbering it.
	r2, err := NewRelay(RelayConfig{
		AgentListenAddr:  "127.0.0.1:0",
		AttachListenAddr: "unix://" + sockPath,
		AuthToken:        "tok",
		PingInterval:     -1,
	})
	if err != nil {
		t.Fatalf("NewRelay r2: %v", err)
	}
	if _, _, err := r2.Start(); err == nil {
		_ = r2.Close()
		t.Fatalf("expected second relay on live unix socket to fail")
	}
}

func TestSplitWSUnixURLWindowsDrivePath(t *testing.T) {
	sock, req, err := splitWSUnixURL("ws+unix://C:/tmp/relay.sock:/v1/relay/attach?target=win-pc/repo-a")
	if err != nil {
		t.Fatalf("splitWSUnixURL windows path: %v", err)
	}
	if sock != "C:/tmp/relay.sock" || req != "/v1/relay/attach?target=win-pc/repo-a" {
		t.Fatalf("unexpected split: sock=%q req=%q", sock, req)
	}
	sock2, req2, err := splitWSUnixURL("ws+unix:///run/fusebox-relay.sock:/v1/relay/attach?target=a/b")
	if err != nil || sock2 != "/run/fusebox-relay.sock" || req2 != "/v1/relay/attach?target=a/b" {
		t.Fatalf("unexpected posix split: sock=%q req=%q err=%v", sock2, req2, err)
	}
}
