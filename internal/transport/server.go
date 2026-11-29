package transport

import (
	"crypto/subtle"
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/devlink123/fuse-box/internal/policy"
	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/gorilla/websocket"
)

const (
	defaultMaxMessageBytes = 16 * 1024 * 1024
	defaultMaxConnections  = 64
)

type ServerConfig struct {
	ListenAddr      string
	AuthToken       string
	TLSConfig       *tls.Config
	TLSCertFile     string
	TLSKeyFile      string
	SimulatedRTT    time.Duration
	MaxInFlight     int
	MaxMessageBytes int64
	MaxConnections  int
	OnPeer          func(peer *Peer, req *http.Request)
	// AllowSource is checked after token auth. nil uses the LAN/private default
	// (RFC1918, loopback, link-local, ULA, 100.64.0.0/10) and denies public IPs.
	AllowSource func(r *http.Request) bool
}

// Server accepts authenticated multiplexed WebSocket tunnel connections on the user's PC.
type Server struct {
	cfg      ServerConfig
	upgrader websocket.Upgrader
	httpSrv  *http.Server
	ln       net.Listener

	mu     sync.Mutex
	closed bool
	peers  map[*Peer]struct{}
}

func NewServer(cfg ServerConfig) *Server {
	if cfg.MaxMessageBytes <= 0 {
		cfg.MaxMessageBytes = defaultMaxMessageBytes
	}
	if cfg.MaxConnections <= 0 {
		cfg.MaxConnections = defaultMaxConnections
	}
	s := &Server{
		cfg:   cfg,
		peers: make(map[*Peer]struct{}),
		upgrader: websocket.Upgrader{
			Subprotocols: []string{protocol.Subprotocol},
			CheckOrigin: func(r *http.Request) bool {
				return true
			},
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc(protocol.TunnelPath, s.handleTunnel)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	return s
}

func (s *Server) serverTLSConfig() (*tls.Config, error) {
	if s.cfg.TLSConfig != nil {
		return s.cfg.TLSConfig.Clone(), nil
	}
	if s.cfg.TLSCertFile != "" && s.cfg.TLSKeyFile != "" {
		cert, err := tls.LoadX509KeyPair(s.cfg.TLSCertFile, s.cfg.TLSKeyFile)
		if err != nil {
			return nil, err
		}
		return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
	}
	return nil, nil
}

func (s *Server) Start() (string, error) {
	tlsCfg, err := s.serverTLSConfig()
	if err != nil {
		return "", err
	}
	var ln net.Listener
	if tlsCfg != nil {
		ln, err = tls.Listen("tcp", s.cfg.ListenAddr, tlsCfg)
	} else {
		ln, err = net.Listen("tcp", s.cfg.ListenAddr)
	}
	if err != nil {
		return "", err
	}
	s.ln = ln
	go func() {
		_ = s.httpSrv.Serve(ln)
	}()
	return ln.Addr().String(), nil
}

func (s *Server) Addr() string {
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	peers := make([]*Peer, 0, len(s.peers))
	for p := range s.peers {
		peers = append(peers, p)
	}
	s.mu.Unlock()

	for _, p := range peers {
		_ = p.Close()
	}
	if s.httpSrv != nil {
		return s.httpSrv.Close()
	}
	return nil
}

func (s *Server) checkAuth(r *http.Request) bool {
	if s.cfg.AuthToken == "" {
		return true
	}
	return checkBearerAuth(r, s.cfg.AuthToken)
}

func checkBearerAuth(r *http.Request, expected string) bool {
	token := strings.TrimSpace(r.Header.Get("X-Fusebox-Token"))
	if token == "" {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			token = strings.TrimSpace(auth[7:])
		}
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(expected)) == 1
}

func (s *Server) sourceAllowed(r *http.Request) bool {
	if s.cfg.AllowSource != nil {
		return s.cfg.AllowSource(r)
	}
	return policy.IsPrivateLAN(policy.IPFromRemoteAddr(r.RemoteAddr))
}

func (s *Server) handleTunnel(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !s.sourceAllowed(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.mu.Lock()
	closed := s.closed
	tooMany := len(s.peers) >= s.cfg.MaxConnections
	s.mu.Unlock()
	if closed || tooMany {
		http.Error(w, "tunnel server unavailable", http.StatusServiceUnavailable)
		return
	}
	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	if s.cfg.MaxMessageBytes > 0 {
		conn.SetReadLimit(s.cfg.MaxMessageBytes)
	}

	var peer *Peer
	peer = NewPeer(conn, PeerOptions{
		MaxInFlight:   s.cfg.MaxInFlight,
		SimulatedRTT:  s.cfg.SimulatedRTT,
		DeferReadLoop: true,
		OnClose: func(_ error) {
			s.mu.Lock()
			delete(s.peers, peer)
			s.mu.Unlock()
		},
	})

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = peer.Close()
		return
	}
	s.peers[peer] = struct{}{}
	s.mu.Unlock()

	if s.cfg.OnPeer != nil {
		s.cfg.OnPeer(peer, r)
	}
	peer.Start()
}

// SetPeerHandlers attaches request/notification handlers on a newly accepted Peer safely.
func SetPeerHandlers(p *Peer, reqHandler RequestHandler, notifHandler NotificationHandler) {
	p.opts.RequestHandler = reqHandler
	p.opts.NotificationHandler = notifHandler
}
