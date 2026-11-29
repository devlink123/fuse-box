package transport

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devlink123/fuse-box/internal/protocol"
)

func ephemeralTLSCert(t *testing.T) (certPEM, keyPEM []byte, rootPool *x509.CertPool) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fusebox-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	rootPool = x509.NewCertPool()
	rootPool.AddCert(mustParseCert(t, der))
	return certPEM, keyPEM, rootPool
}

func mustParseCert(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func tlsConfigFromPEM(t *testing.T, certPEM, keyPEM []byte) *tls.Config {
	t.Helper()
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
}

func TestWSSRoundTrip(t *testing.T) {
	certPEM, keyPEM, rootPool := ephemeralTLSCert(t)
	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	_ = os.WriteFile(certFile, certPEM, 0600)
	_ = os.WriteFile(keyFile, keyPEM, 0600)

	srv := NewServer(ServerConfig{
		ListenAddr:  "127.0.0.1:0",
		TLSCertFile: certFile,
		TLSKeyFile:  keyFile,
		OnPeer: func(peer *Peer, _ *http.Request) {
			SetPeerHandlers(peer, func(_ context.Context, _ *protocol.Envelope) (any, error) {
				return protocol.PingResponse{HostTimeNs: 7}, nil
			}, nil)
		},
	})
	addr, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	client := NewClient(ClientConfig{
		URL:         "wss://" + addr + protocol.TunnelPath,
		TLSConfig:   &tls.Config{RootCAs: rootPool, MinVersion: tls.VersionTLS12},
		DialTimeout: 2 * time.Second,
	})
	if err := client.Connect(context.Background()); err != nil {
		t.Fatalf("wss connect: %v", err)
	}
	defer client.Close()

	var resp protocol.PingResponse
	if err := client.Call(context.Background(), "s1", "", protocol.MethodSessionPing, nil, &resp); err != nil {
		t.Fatalf("ping over wss: %v", err)
	}
	if resp.HostTimeNs != 7 {
		t.Fatalf("unexpected ping: %+v", resp)
	}
}

func TestWSSMidSessionDropReconnectChaos(t *testing.T) {
	certPEM, keyPEM, rootPool := ephemeralTLSCert(t)
	tlsCfg := tlsConfigFromPEM(t, certPEM, keyPEM)

	var (
		peerMu     sync.Mutex
		activePeer *Peer
		reconnects atomic.Int32
	)

	srv := NewServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		TLSConfig:  tlsCfg,
		OnPeer: func(peer *Peer, _ *http.Request) {
			SetPeerHandlers(peer, func(ctx context.Context, env *protocol.Envelope) (any, error) {
				if env.Method == "hold.op" {
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-time.After(800 * time.Millisecond):
						return map[string]string{"ok": "slow"}, nil
					}
				}
				return protocol.PingResponse{HostTimeNs: 42}, nil
			}, nil)
			peerMu.Lock()
			activePeer = peer
			peerMu.Unlock()
		},
	})
	addr, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	client := NewClient(ClientConfig{
		URL:           "wss://" + addr + protocol.TunnelPath,
		TLSConfig:     &tls.Config{RootCAs: rootPool, MinVersion: tls.VersionTLS12},
		RetryBackoffs: []time.Duration{30 * time.Millisecond, 60 * time.Millisecond, 120 * time.Millisecond},
		DialTimeout:   time.Second,
		OnConnect: func(_ context.Context, _ *Peer, isReconnect bool) error {
			if isReconnect {
				reconnects.Add(1)
			}
			return nil
		},
	})
	if err := client.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	var inflight sync.WaitGroup
	inflight.Add(3)
	for i := 0; i < 3; i++ {
		go func() {
			defer inflight.Done()
			_ = client.Call(context.Background(), "s1", "", "hold.op", nil, nil)
		}()
	}

	time.Sleep(50 * time.Millisecond)
	peerMu.Lock()
	p := activePeer
	peerMu.Unlock()
	if p == nil {
		t.Fatal("missing active peer")
	}
	_ = p.Close()

	waitReconnect := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitReconnect) {
		if reconnects.Load() >= 1 && client.State() == StateConnected {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if client.State() != StateConnected {
		t.Fatalf("expected client reconnected, state=%s", client.State())
	}
	if reconnects.Load() < 1 {
		t.Fatalf("expected OnConnect reconnect hook")
	}

	var ping protocol.PingResponse
	if err := client.Call(context.Background(), "s1", "", protocol.MethodSessionPing, nil, &ping); err != nil {
		t.Fatalf("post-reconnect ping failed: %v", err)
	}
	if ping.HostTimeNs != 42 {
		t.Fatalf("unexpected ping after reconnect: %+v", ping)
	}

	inflight.Wait()
}
