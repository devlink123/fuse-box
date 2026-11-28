package transport

import (
	"crypto/subtle"
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/gorilla/websocket"
)

type ServerConfig struct {
	ListenAddr   string
	AuthToken    string
	TLSConfig    *tls.Config
	TLSCertFile  string
	TLSKeyFile   string
	SimulatedRTT time.Duration
	MaxInFlight  int
	OnPeer       func(peer *Peer, req *http.Request)
}

// Server accepts authenticated multiplexed WebSocket tunnel connections on the user's PC.
type Server struct {
	cfg      ServerConfig
	upgrader websocket.Upgrader
	httpSrv  *http.Server
	ln       net.Listener

	mu    sync.Mutex
	peers map[*Peer]struct{}
}

func NewServer(cfg ServerConfig) *Server {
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
	token := strings.TrimSpace(r.Header.Get("X-Fusebox-Token"))
	if token == "" {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			token = strings.TrimSpace(auth[7:])
		}
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(s.cfg.AuthToken)) == 1
}

func (s *Server) handleTunnel(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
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
