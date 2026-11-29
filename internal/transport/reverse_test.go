package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devlink123/fuse-box/internal/protocol"
)

func TestClassifyAddrAndAddrs(t *testing.T) {
	cases := []struct {
		ip   string
		want AddrScope
	}{
		{"127.0.0.1", ScopeLoopback},
		{"::1", ScopeLoopback},
		{"::ffff:127.0.0.1", ScopeLoopback},
		{"10.0.0.5", ScopeLAN},
		{"172.16.0.1", ScopeLAN},
		{"172.31.255.254", ScopeLAN},
		{"192.168.1.42", ScopeLAN},
		{"::ffff:192.168.1.42", ScopeLAN},
		{"169.254.10.20", ScopeLAN},
		{"fe80::1", ScopeLAN},
		{"fc00::1", ScopeLAN},
		{"fd12:3456::1", ScopeLAN},
		{"100.64.0.1", ScopeLAN},      // Tailscale / CGNAT start
		{"100.127.255.254", ScopeLAN}, // CGNAT end
		{"100.128.0.1", ScopePublic},
		{"172.32.0.1", ScopePublic},
		{"8.8.8.8", ScopePublic},
		{"93.184.216.34", ScopePublic},
		{"2001:4860:4860::8888", ScopePublic},
	}
	for _, tc := range cases {
		ip := netip.MustParseAddr(tc.ip)
		if got := ClassifyAddr(ip); got != tc.want {
			t.Errorf("ClassifyAddr(%s) = %s, want %s", tc.ip, got, tc.want)
		}
	}

	if got := ClassifyAddrs([]netip.Addr{
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("192.168.1.10"),
	}); got != ScopeLAN {
		t.Fatalf("loopback + LAN should be LAN, got %s", got)
	}
	if got := ClassifyAddrs([]netip.Addr{
		netip.MustParseAddr("192.168.1.10"),
		netip.MustParseAddr("8.8.8.8"),
	}); got != ScopePublic {
		t.Fatalf("LAN + public must be Public, got %s", got)
	}
	if got := ClassifyAddrs(nil); got != ScopePublic {
		t.Fatalf("empty addrs must be Public, got %s", got)
	}
}

func TestPlanDialPolicyAndInternalDNS(t *testing.T) {
	ctx := context.Background()
	fakeDNS := func(records map[string][]string) func(context.Context, string) ([]netip.Addr, error) {
		return func(_ context.Context, host string) ([]netip.Addr, error) {
			raw, ok := records[host]
			if !ok {
				return nil, errors.New("no such host")
			}
			out := make([]netip.Addr, 0, len(raw))
			for _, s := range raw {
				out = append(out, netip.MustParseAddr(s))
			}
			return out, nil
		}
	}

	// 1. Loopback ws:// allowed silently.
	plan, err := PlanDial(ctx, "ws://127.0.0.1:8765/v1/reverse", DialSecurity{})
	if err != nil {
		t.Fatalf("loopback ws: %v", err)
	}
	if plan.Scope != ScopeLoopback || plan.Warning != "" || plan.NetDial == nil {
		t.Fatalf("unexpected loopback plan: %+v", plan)
	}

	// 2. --require-tls blocks ws:// even on loopback and LAN.
	if _, err := PlanDial(ctx, "ws://127.0.0.1:8765/v1/reverse", DialSecurity{RequireTLS: true}); !errors.Is(err, ErrInsecureTransport) {
		t.Fatalf("expected ErrInsecureTransport for loopback + RequireTLS, got %v", err)
	}

	// 3. Internal DNS resolving strictly to private/CGNAT IPs -> allowed with warning.
	lanDNS := fakeDNS(map[string][]string{
		"devbox.internal": {"10.20.30.40", "100.64.12.34"},
		"mixed.internal":  {"192.168.1.5", "93.184.216.34"},
		"vps.example.com": {"93.184.216.34"},
	})
	plan, err = PlanDial(ctx, "ws://devbox.internal:8765/v1/reverse", DialSecurity{LookupIP: lanDNS})
	if err != nil {
		t.Fatalf("internal DNS LAN ws: %v", err)
	}
	if plan.Scope != ScopeLAN || plan.Warning == "" || plan.NetDial == nil {
		t.Fatalf("expected ScopeLAN + warning + pinned NetDial, got %+v", plan)
	}
	if _, err := PlanDial(ctx, "ws://devbox.internal:8765/v1/reverse", DialSecurity{RequireTLS: true, LookupIP: lanDNS}); !errors.Is(err, ErrInsecureTransport) {
		t.Fatalf("expected ErrInsecureTransport for LAN + RequireTLS, got %v", err)
	}

	// 4. DNS returning mixed LAN + public IPs must fail closed.
	if _, err := PlanDial(ctx, "ws://mixed.internal:8765/v1/reverse", DialSecurity{LookupIP: lanDNS}); !errors.Is(err, ErrInsecureTransport) {
		t.Fatalf("expected ErrInsecureTransport for mixed IPs, got %v", err)
	}

	// 5. Public ws:// fails closed by default; allowed with warning when AllowInsecureWS=true.
	if _, err := PlanDial(ctx, "ws://vps.example.com:8765/v1/reverse", DialSecurity{LookupIP: lanDNS}); !errors.Is(err, ErrInsecureTransport) {
		t.Fatalf("expected ErrInsecureTransport for public ws://, got %v", err)
	}
	plan, err = PlanDial(ctx, "ws://vps.example.com:8765/v1/reverse", DialSecurity{AllowInsecureWS: true, LookupIP: lanDNS})
	if err != nil || plan.Warning == "" || plan.Scope != ScopePublic {
		t.Fatalf("expected public ws with AllowInsecureWS to warn and pass, got plan=%+v err=%v", plan, err)
	}

	// 6. wss:// with colon/uppercase fingerprint normalizes cleanly and does not fail on DNS error (proxy-friendly).
	rawHex := strings.Repeat("AB", 32)
	plan, err = PlanDial(ctx, "wss://unreachable-dns.example:8765/v1/reverse", DialSecurity{
		Fingerprint: "SHA256:" + rawHex,
		LookupIP:    lanDNS,
	})
	if err != nil {
		t.Fatalf("wss with fingerprint: %v", err)
	}
	if plan.Fingerprint != "sha256:"+strings.Repeat("ab", 32) {
		t.Fatalf("unexpected normalized fingerprint: %q", plan.Fingerprint)
	}
	if plan.TLS == nil || !plan.TLS.InsecureSkipVerify || plan.TLS.VerifyConnection == nil {
		t.Fatalf("expected pinned TLS config, got %+v", plan.TLS)
	}

	// 7. Config errors wrap ErrInvalidDialConfig.
	for _, tc := range []struct {
		url string
		sec DialSecurity
	}{
		{"http://127.0.0.1:8765", DialSecurity{}},
		{"ws://127.0.0.1:8765/v1/reverse", DialSecurity{Fingerprint: "sha256:" + rawHex}},
		{"wss://127.0.0.1:8765/v1/reverse", DialSecurity{Fingerprint: "not-a-hex-digest"}},
		{"ws://127.0.0.1:8765/v1/reverse", DialSecurity{RequireTLS: true, AllowInsecureWS: true}},
	} {
		if _, err := PlanDial(ctx, tc.url, tc.sec); !errors.Is(err, ErrInvalidDialConfig) {
			t.Errorf("PlanDial(%q, %+v) err=%v, want ErrInvalidDialConfig", tc.url, tc.sec, err)
		}
	}
}

func TestLoadOrCreateListenCertPersistence(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "fusebox-cfg")
	cert1, fp1, err := LoadOrCreateListenCert(dir)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	if !strings.HasPrefix(fp1, "sha256:") || len(cert1.Certificate) == 0 {
		t.Fatalf("unexpected cert/fp: %q", fp1)
	}
	cert2, fp2, err := LoadOrCreateListenCert(dir)
	if err != nil {
		t.Fatalf("reload cert: %v", err)
	}
	if cert1.Certificate == nil || fp1 != fp2 || len(cert2.Certificate) == 0 {
		t.Fatalf("expected persistent fingerprint %s == %s", fp1, fp2)
	}

	// Recover cleanly from an orphaned listen-key.pem without listen-cert.pem.
	orphanDir := filepath.Join(t.TempDir(), "orphan")
	if err := os.MkdirAll(orphanDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(orphanDir, listenKeyFile), []byte("stale-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, fp3, err := LoadOrCreateListenCert(orphanDir); err != nil || !strings.HasPrefix(fp3, "sha256:") {
		t.Fatalf("expected recovery from orphaned key file, got fp=%q err=%v", fp3, err)
	}

	// RedactURL strips both userinfo password and query/fragment.
	redacted := RedactURL("wss://alice:s3cr3t@vps.example.com:8765/v1/reverse?token=rawtok#frag")
	if strings.Contains(redacted, "s3cr3t") || strings.Contains(redacted, "rawtok") || strings.Contains(redacted, "frag") {
		t.Fatalf("RedactURL leaked secret: %q", redacted)
	}
}

func TestReverseConnectRoundTripWithPinnedTLS(t *testing.T) {
	cert, fp, err := LoadOrCreateListenCert(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	ln, err := NewReverseListener(ReverseListenerConfig{
		ListenAddr: "127.0.0.1:0",
		AuthToken:  "rev-secret",
		TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := ln.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var opens atomic.Int32
	client := NewClient(ClientConfig{
		Acceptor:    ln,
		DialTimeout: 2 * time.Second,
		OnConnect: func(ctx context.Context, peer *Peer, isReconnect bool) error {
			opens.Add(1)
			var resp protocol.PingResponse
			return peer.Call(ctx, "sess-rev", "", protocol.MethodSessionPing, nil, &resp)
		},
	})
	defer client.Close()

	dialCtx, dialCancel := context.WithCancel(context.Background())
	defer dialCancel()
	dialErrCh := make(chan error, 1)
	go func() {
		dialErrCh <- RunReverseDialer(dialCtx, ReverseDialerConfig{
			URL:       "wss://" + addr + protocol.ReversePath,
			AuthToken: "rev-secret",
			Security:  DialSecurity{Fingerprint: fp},
			Backoffs:  []time.Duration{0, 20 * time.Millisecond},
			Attach: func(peer *Peer) {
				SetPeerHandlers(peer, func(_ context.Context, env *protocol.Envelope) (any, error) {
					if env.Method == protocol.MethodSessionPing {
						return protocol.PingResponse{HostTimeNs: 12345}, nil
					}
					return map[string]string{"method": env.Method}, nil
				}, nil)
			},
		})
	}()

	connectCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Connect(connectCtx); err != nil {
		t.Fatalf("passive client Connect: %v", err)
	}

	var resp protocol.PingResponse
	if err := client.Call(context.Background(), "sess-rev", "", protocol.MethodSessionPing, nil, &resp); err != nil {
		t.Fatalf("Call over reverse tunnel: %v", err)
	}
	if resp.HostTimeNs != 12345 || opens.Load() != 1 {
		t.Fatalf("unexpected ping=%+v opens=%d", resp, opens.Load())
	}

	dialCancel()
	if err := <-dialErrCh; err != nil {
		t.Fatalf("RunReverseDialer exit: %v", err)
	}
}

func TestReverseConnectFatalAuthAndTLSErrors(t *testing.T) {
	cert, fp, err := LoadOrCreateListenCert(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := NewReverseListener(ReverseListenerConfig{
		ListenAddr: "127.0.0.1:0",
		AuthToken:  "good-token",
		TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := ln.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	noopAttach := func(*Peer) {}
	url := "wss://" + addr + protocol.ReversePath

	// Wrong fingerprint must fail immediately without retrying forever.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err = RunReverseDialer(ctx, ReverseDialerConfig{
		URL:       url,
		AuthToken: "good-token",
		Security:  DialSecurity{Fingerprint: "sha256:" + strings.Repeat("00", 32)},
		Attach:    noopAttach,
	})
	if !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("expected ErrFingerprintMismatch, got %v", err)
	}

	// Self-signed without fingerprint must fail immediately.
	err = RunReverseDialer(ctx, ReverseDialerConfig{
		URL:       url,
		AuthToken: "good-token",
		Attach:    noopAttach,
	})
	if err == nil || !strings.Contains(err.Error(), "not trusted") {
		t.Fatalf("expected untrusted cert error, got %v", err)
	}

	// Wrong token with valid fingerprint must fail immediately (401).
	err = RunReverseDialer(ctx, ReverseDialerConfig{
		URL:       url,
		AuthToken: "wrong-token",
		Security:  DialSecurity{Fingerprint: fp},
		Attach:    noopAttach,
	})
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 unauthorized error, got %v", err)
	}
}

func TestReverseConnectTakeoverReconnectAndPostExpiryRecovery(t *testing.T) {
	ln, err := NewReverseListener(ReverseListenerConfig{
		ListenAddr: "127.0.0.1:0",
		AuthToken:  "tok",
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := ln.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var (
		reconnects atomic.Int32
		expired    atomic.Int32
		peerMu     sync.Mutex
		lastPeer   *Peer
	)

	client := NewClient(ClientConfig{
		Acceptor:    ln,
		GracePeriod: 180 * time.Millisecond,
		DialTimeout: 2 * time.Second,
		OnConnect: func(_ context.Context, _ *Peer, isReconnect bool) error {
			if isReconnect {
				reconnects.Add(1)
			}
			return nil
		},
		OnExpire: func(_ error) {
			expired.Add(1)
		},
	})
	defer client.Close()

	url := "ws://" + addr + protocol.ReversePath
	startAgent := func(ctx context.Context, tag int64) <-chan error {
		ch := make(chan error, 1)
		go func() {
			ch <- RunReverseDialer(ctx, ReverseDialerConfig{
				URL:       url,
				AuthToken: "tok",
				Backoffs:  []time.Duration{0, 5 * time.Second},
				Attach: func(peer *Peer) {
					SetPeerHandlers(peer, func(_ context.Context, _ *protocol.Envelope) (any, error) {
						return protocol.PingResponse{HostTimeNs: tag}, nil
					}, nil)
				},
				OnConnected: func(peer *Peer) {
					peerMu.Lock()
					lastPeer = peer
					peerMu.Unlock()
				},
			})
		}()
		return ch
	}

	// Phase 1: Initial connect.
	ctx1, cancel1 := context.WithCancel(context.Background())
	done1 := startAgent(ctx1, 100)
	if err := client.Connect(context.Background()); err != nil {
		t.Fatalf("initial connect: %v", err)
	}
	var ping protocol.PingResponse
	if err := client.Call(context.Background(), "s", "", protocol.MethodSessionPing, nil, &ping); err != nil || ping.HostTimeNs != 100 {
		t.Fatalf("phase 1 ping: resp=%+v err=%v", ping, err)
	}

	// Phase 2: Mid-session drop -> automatic reconnect within grace period.
	peerMu.Lock()
	p := lastPeer
	peerMu.Unlock()
	_ = p.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if reconnects.Load() >= 1 && client.State() == StateConnected {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if client.State() != StateConnected || reconnects.Load() < 1 {
		t.Fatalf("expected reconnect within grace: state=%s reconnects=%d", client.State(), reconnects.Load())
	}

	// Phase 3: Live takeover by a newer authenticated agent connection.
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := startAgent(ctx2, 200)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if err := client.Call(context.Background(), "s", "", protocol.MethodSessionPing, nil, &ping); err == nil && ping.HostTimeNs == 200 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if ping.HostTimeNs != 200 {
		t.Fatalf("expected takeover ping=200, got %+v", ping)
	}

	// Stop both agents and let grace period expire.
	cancel1()
	cancel2()
	<-done1
	<-done2

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if client.State() == StateExpired && expired.Load() >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if client.State() != StateExpired {
		t.Fatalf("expected StateExpired after grace, got %s", client.State())
	}
	if err := client.Call(context.Background(), "s", "", protocol.MethodSessionPing, nil, &ping); err == nil {
		t.Fatalf("expected ENOTCONN while expired")
	}

	// Phase 4: Agent reconnects AFTER expiry -> mount recovers automatically.
	ctx3, cancel3 := context.WithCancel(context.Background())
	done3 := startAgent(ctx3, 300)
	defer func() {
		cancel3()
		<-done3
	}()

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if client.State() == StateConnected {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if client.State() != StateConnected {
		t.Fatalf("expected post-expiry recovery to StateConnected, got %s", client.State())
	}
	if err := client.Call(context.Background(), "s", "", protocol.MethodSessionPing, nil, &ping); err != nil || ping.HostTimeNs != 300 {
		t.Fatalf("post-expiry ping failed: resp=%+v err=%v", ping, err)
	}
}
