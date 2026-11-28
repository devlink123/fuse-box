package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// VsockHostCID is the well-known virtio-vsock CID for the KVM host (VMADDR_CID_HOST).
	VsockHostCID uint32 = 2

	// DefaultVsockExecPort is the host->guest exec RPC vsock port.
	DefaultVsockExecPort uint32 = 5000

	// DefaultVsockControlPort is the guest->host vsock port bridged to host FUSEBOX_CONTROL_SOCK.
	// Firecracker connects guest AF_VSOCK(CID=2, Port=5001) to <vsock_uds_path>_5001 on the host.
	DefaultVsockControlPort uint32 = 5001

	// DefaultVsockTunnelPort is the guest->host vsock port bridged to the host authenticating WebSocket reverse proxy.
	// Firecracker connects guest AF_VSOCK(CID=2, Port=5002) to <vsock_uds_path>_5002 on the host.
	DefaultVsockTunnelPort uint32 = 5002

	// DefaultVirtioFSTag is the default virtio-fs mount tag exposed into the Firecracker guest.
	DefaultVirtioFSTag = "workspace"

	// DefaultGuestControlSock is the control socket path inside the Firecracker microVM.
	DefaultGuestControlSock = "/opt/fusebox/run/ctrl.sock"

	// maxVsockUDSPathLen keeps base Firecracker vsock UDS paths short enough that
	// appending "_65535" (6 bytes) stays strictly below Linux UNIX_PATH_MAX (108 bytes).
	maxVsockUDSPathLen   = 90
	maxUnixSocketPathLen = 104
)

// VsockAddr implements net.Addr for virtio-vsock endpoints.
type VsockAddr struct {
	CID  uint32
	Port uint32
}

func (a VsockAddr) Network() string { return "vsock" }
func (a VsockAddr) String() string  { return fmt.Sprintf("vsock(%d:%d)", a.CID, a.Port) }

// VsockHostPortPath returns the host-side Unix domain socket path that Firecracker
// connects to when a guest dials AF_VSOCK(VMADDR_CID_HOST, port), validating that it
// fits within Linux UNIX_PATH_MAX.
func VsockHostPortPath(vsockUDS string, port uint32) (string, error) {
	if vsockUDS == "" {
		return "", fmt.Errorf("vsock UDS path is required")
	}
	if port == 0 {
		return "", fmt.Errorf("vsock port must be > 0")
	}
	listenPath := fmt.Sprintf("%s_%d", vsockUDS, port)
	if len(listenPath) > maxUnixSocketPathLen {
		return "", fmt.Errorf("vsock bridge socket path %q (%d bytes) exceeds safe UNIX_PATH_MAX limit (%d bytes); use a shorter vsock UDS path (<= %d bytes)",
			listenPath, len(listenPath), maxUnixSocketPathLen, maxVsockUDSPathLen)
	}
	return listenPath, nil
}

func shortSocketRootDir() string {
	if runtime.GOOS == "linux" {
		return "/tmp"
	}
	return os.TempDir()
}

func shortPathHash(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:8]
}

// ResolveShortVsockUDS returns a Firecracker vsock UDS path guaranteed to be <= 90 bytes
// so derived host listener paths (<uds>_5001, <uds>_5002) never exceed UNIX_PATH_MAX (108 bytes).
// When the preferred path under workDir is too long, it falls back to /tmp/fbx-fc-<hash>/v.sock.
func ResolveShortVsockUDS(workDir, sessionID string) (udsPath string, shortDir string) {
	candidate := filepath.Join(workDir, fcJailVsockName)
	if len(candidate) <= maxVsockUDSPathLen {
		return candidate, ""
	}
	shortDir = filepath.Join(shortSocketRootDir(), "fbx-fc-"+shortPathHash(workDir, sessionID))
	return filepath.Join(shortDir, "v.sock"), shortDir
}

// VirtioFSConfig configures a host-side virtiofsd daemon sharing a host-mounted
// workspace (e.g. host-side fusebox-fused mount) into a zero-NIC Firecracker microVM.
type VirtioFSConfig struct {
	Bin               string // Path to virtiofsd binary (default: PATH lookup or /usr/libexec/virtiofsd)
	SharedDir         string // Host directory to share (e.g. FUSEMountDir)
	SocketPath        string // Host vhost-user-fs Unix domain socket path
	Tag               string // Guest mount tag (default "workspace")
	Sandbox           string // "namespace" (default), "chroot", or "none"
	Cache             string // "auto" (default), "always", or "never"
	AnnounceSubmounts bool   // Include --announce-submounts
	ReadOnly          bool   // Export shared directory read-only
}

// VirtiofsdLaunch describes the resolved host-side virtiofsd process command and socket path.
type VirtiofsdLaunch struct {
	Bin        string
	Args       []string
	SocketPath string
	SharedDir  string
	Tag        string
}

// BuildVirtiofsdLaunch validates cfg and builds hardened virtiofsd command-line arguments.
func BuildVirtiofsdLaunch(cfg VirtioFSConfig) (VirtiofsdLaunch, error) {
	if strings.TrimSpace(cfg.SharedDir) == "" {
		return VirtiofsdLaunch{}, fmt.Errorf("virtiofsd requires a non-empty shared_dir")
	}
	bin := strings.TrimSpace(cfg.Bin)
	if bin == "" {
		if lp, err := exec.LookPath("virtiofsd"); err == nil {
			bin = lp
		} else {
			bin = "/usr/libexec/virtiofsd"
		}
	}
	if absBin, err := filepath.Abs(bin); err == nil {
		bin = absBin
	}

	sharedDir := cfg.SharedDir
	if absShared, err := filepath.Abs(sharedDir); err == nil {
		sharedDir = absShared
	}

	sockPath := strings.TrimSpace(cfg.SocketPath)
	if sockPath == "" {
		return VirtiofsdLaunch{}, fmt.Errorf("virtiofsd requires a non-empty socket_path")
	}
	if len(sockPath) > maxUnixSocketPathLen {
		shortDir := filepath.Join(shortSocketRootDir(), "fbx-vfs-"+shortPathHash(sharedDir, sockPath))
		sockPath = filepath.Join(shortDir, "vfs.sock")
	}

	tag := strings.TrimSpace(cfg.Tag)
	if tag == "" {
		tag = DefaultVirtioFSTag
	}
	sandboxMode := strings.TrimSpace(cfg.Sandbox)
	if sandboxMode == "" {
		sandboxMode = "namespace"
	}
	switch sandboxMode {
	case "namespace", "chroot", "none":
	default:
		return VirtiofsdLaunch{}, fmt.Errorf("unsupported virtiofsd sandbox mode %q (expected namespace, chroot, or none)", sandboxMode)
	}

	cacheMode := strings.TrimSpace(cfg.Cache)
	if cacheMode == "" {
		cacheMode = "auto"
	}
	switch cacheMode {
	case "auto", "always", "never":
	default:
		return VirtiofsdLaunch{}, fmt.Errorf("unsupported virtiofsd cache mode %q (expected auto, always, or never)", cacheMode)
	}

	args := []string{
		"--socket-path", sockPath,
		"--shared-dir", sharedDir,
		"--sandbox", sandboxMode,
		"--cache", cacheMode,
	}
	if cfg.AnnounceSubmounts {
		args = append(args, "--announce-submounts")
	}
	if cfg.ReadOnly {
		args = append(args, "--readonly")
	}

	return VirtiofsdLaunch{
		Bin:        bin,
		Args:       args,
		SocketPath: sockPath,
		SharedDir:  sharedDir,
		Tag:        tag,
	}, nil
}

type closeWriter interface {
	CloseWrite() error
}

type closeReader interface {
	CloseRead() error
}

// bufferedConn wraps a net.Conn whose initial bytes may already be buffered in a *bufio.Reader
// while preserving CloseWrite/CloseRead half-close methods on the underlying connection.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

func (c *bufferedConn) CloseRead() error {
	if cr, ok := c.Conn.(closeReader); ok {
		return cr.CloseRead()
	}
	return nil
}

func halfCloseWrite(c net.Conn) {
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

// relayBidirectional copies bytes between a and b in both directions and propagates
// TCP/Unix/AF_VSOCK half-close (CloseWrite) on EOF so request/response protocols do
// not suffer premature truncation or deadlocks.
func relayBidirectional(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	copyOne := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		halfCloseWrite(dst)
	}

	go copyOne(b, a)
	go copyOne(a, b)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

type connTracker struct {
	mu    sync.Mutex
	conns map[net.Conn]struct{}
}

func newConnTracker() *connTracker {
	return &connTracker{conns: make(map[net.Conn]struct{})}
}

func (t *connTracker) add(c net.Conn) {
	t.mu.Lock()
	t.conns[c] = struct{}{}
	t.mu.Unlock()
}

func (t *connTracker) remove(c net.Conn) {
	t.mu.Lock()
	delete(t.conns, c)
	t.mu.Unlock()
}

func (t *connTracker) closeAll() {
	t.mu.Lock()
	list := make([]net.Conn, 0, len(t.conns))
	for c := range t.conns {
		list = append(list, c)
	}
	t.mu.Unlock()
	for _, c := range list {
		_ = c.Close()
	}
}

// VsockControlBridgeConfig configures the KVM host-side listener that bridges
// guest AF_VSOCK(CID=2, Port=5001) streams to the host's FUSEBOX_CONTROL_SOCK.
type VsockControlBridgeConfig struct {
	VsockUDS        string        // Base Firecracker vsock UDS path (bridge listens on <VsockUDS>_<Port>)
	Port            uint32        // Guest->host vsock port (default DefaultVsockControlPort = 5001)
	HostControlSock string        // Host-side FUSEBOX_CONTROL_SOCK Unix domain socket path
	DialTimeout     time.Duration // Default 5s
	DialHost        func(ctx context.Context) (net.Conn, error)
}

// VsockControlBridge relays guest->host control socket streams over Firecracker's
// virtio-vsock host UDS (<vsock_uds_path>_5001) without exposing FUSEBOX_TOKEN or any
// guest network interface inside the microVM.
type VsockControlBridge struct {
	listenPath string
	ln         net.Listener
	dialHost   func(ctx context.Context) (net.Conn, error)
	ctx        context.Context
	cancel     context.CancelFunc
	tracker    *connTracker
	wg         sync.WaitGroup
	closeOnce  sync.Once
}

// StartVsockControlBridge binds <VsockUDS>_<Port> (0600) and starts relaying incoming
// Firecracker guest connections to HostControlSock.
func StartVsockControlBridge(cfg VsockControlBridgeConfig) (*VsockControlBridge, error) {
	port := cfg.Port
	if port == 0 {
		port = DefaultVsockControlPort
	}
	listenPath, err := VsockHostPortPath(cfg.VsockUDS, port)
	if err != nil {
		return nil, err
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 5 * time.Second
	}
	dialHost := cfg.DialHost
	if dialHost == nil {
		if strings.TrimSpace(cfg.HostControlSock) == "" {
			return nil, fmt.Errorf("VsockControlBridge requires HostControlSock or DialHost")
		}
		targetSock := cfg.HostControlSock
		dialHost = func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "unix", targetSock)
		}
	}

	if err := os.MkdirAll(filepath.Dir(listenPath), 0700); err != nil {
		return nil, fmt.Errorf("create vsock control bridge dir: %w", err)
	}
	_ = os.Remove(listenPath)

	ln, err := net.Listen("unix", listenPath)
	if err != nil {
		return nil, fmt.Errorf("listen vsock control bridge %s: %w", listenPath, err)
	}
	_ = os.Chmod(listenPath, 0600)

	ctx, cancel := context.WithCancel(context.Background())
	b := &VsockControlBridge{
		listenPath: listenPath,
		ln:         ln,
		dialHost:   dialHost,
		ctx:        ctx,
		cancel:     cancel,
		tracker:    newConnTracker(),
	}
	b.wg.Add(1)
	go b.acceptLoop()
	return b, nil
}

func (b *VsockControlBridge) ListenPath() string { return b.listenPath }

func (b *VsockControlBridge) acceptLoop() {
	defer b.wg.Done()
	for {
		guestConn, err := b.ln.Accept()
		if err != nil {
			if b.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		b.wg.Add(1)
		go func(gc net.Conn) {
			defer b.wg.Done()
			b.tracker.add(gc)
			defer func() {
				b.tracker.remove(gc)
				_ = gc.Close()
			}()

			hostConn, err := b.dialHost(b.ctx)
			if err != nil {
				return
			}
			b.tracker.add(hostConn)
			defer func() {
				b.tracker.remove(hostConn)
				_ = hostConn.Close()
			}()

			relayBidirectional(gc, hostConn)
		}(guestConn)
	}
}

func (b *VsockControlBridge) Close() error {
	var err error
	b.closeOnce.Do(func() {
		b.cancel()
		err = b.ln.Close()
		b.tracker.closeAll()
		b.wg.Wait()
		_ = os.Remove(b.listenPath)
	})
	return err
}

// ControlSocketRelayConfig configures the guest-side Unix socket -> host vsock relay
// run by fusebox-guest-agent inside the Firecracker microVM.
type ControlSocketRelayConfig struct {
	ListenSock string      // Guest Unix socket path (default "/opt/fusebox/run/ctrl.sock")
	DirMode    os.FileMode // Default 0755
	SocketMode os.FileMode // Default 0666 inside guest so unprivileged guest UID can run proxy-bash
	HostCID    uint32      // Default VsockHostCID (2)
	HostPort   uint32      // Default DefaultVsockControlPort (5001)
	DialHost   func(ctx context.Context) (net.Conn, error)
}

// ControlSocketRelay binds a guest-local Unix domain socket (e.g. /opt/fusebox/run/ctrl.sock)
// and relays every incoming connection bidirectionally to AF_VSOCK(HostCID, HostPort).
type ControlSocketRelay struct {
	listenPath string
	ln         net.Listener
	dialHost   func(ctx context.Context) (net.Conn, error)
	ctx        context.Context
	cancel     context.CancelFunc
	tracker    *connTracker
	wg         sync.WaitGroup
	closeOnce  sync.Once
}

// StartControlSocketRelay creates the parent directory, binds ListenSock, sets permissions,
// and starts relaying guest Unix streams to the host vsock bridge.
func StartControlSocketRelay(cfg ControlSocketRelayConfig) (*ControlSocketRelay, error) {
	listenSock := strings.TrimSpace(cfg.ListenSock)
	if listenSock == "" {
		listenSock = DefaultGuestControlSock
	}
	dirMode := cfg.DirMode
	if dirMode == 0 {
		dirMode = 0755
	}
	sockMode := cfg.SocketMode
	if sockMode == 0 {
		sockMode = 0666
	}
	hostCID := cfg.HostCID
	if hostCID == 0 {
		hostCID = VsockHostCID
	}
	hostPort := cfg.HostPort
	if hostPort == 0 {
		hostPort = DefaultVsockControlPort
	}
	dialHost := cfg.DialHost
	if dialHost == nil {
		dialHost = func(_ context.Context) (net.Conn, error) {
			return DialVsock(hostCID, hostPort)
		}
	}

	if err := os.MkdirAll(filepath.Dir(listenSock), dirMode); err != nil {
		return nil, fmt.Errorf("create guest control socket dir: %w", err)
	}
	_ = os.Remove(listenSock)

	ln, err := net.Listen("unix", listenSock)
	if err != nil {
		return nil, fmt.Errorf("listen guest control socket %s: %w", listenSock, err)
	}
	_ = os.Chmod(listenSock, sockMode)

	ctx, cancel := context.WithCancel(context.Background())
	r := &ControlSocketRelay{
		listenPath: listenSock,
		ln:         ln,
		dialHost:   dialHost,
		ctx:        ctx,
		cancel:     cancel,
		tracker:    newConnTracker(),
	}
	r.wg.Add(1)
	go r.acceptLoop()
	return r, nil
}

func (r *ControlSocketRelay) ListenPath() string { return r.listenPath }

func (r *ControlSocketRelay) acceptLoop() {
	defer r.wg.Done()
	for {
		clientConn, err := r.ln.Accept()
		if err != nil {
			if r.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		r.wg.Add(1)
		go func(cc net.Conn) {
			defer r.wg.Done()
			r.tracker.add(cc)
			defer func() {
				r.tracker.remove(cc)
				_ = cc.Close()
			}()

			hostConn, err := r.dialHost(r.ctx)
			if err != nil {
				return
			}
			r.tracker.add(hostConn)
			defer func() {
				r.tracker.remove(hostConn)
				_ = hostConn.Close()
			}()

			relayBidirectional(cc, hostConn)
		}(clientConn)
	}
}

func (r *ControlSocketRelay) Close() error {
	var err error
	r.closeOnce.Do(func() {
		r.cancel()
		err = r.ln.Close()
		r.tracker.closeAll()
		r.wg.Wait()
		_ = os.Remove(r.listenPath)
	})
	return err
}

// VsockTunnelBridgeConfig configures the KVM host-side authenticating HTTP/WebSocket
// reverse proxy on <VsockUDS>_<Port> (default 5002).
//
// Security Invariant #1: HostToken is injected ONLY by the host bridge on outbound
// upstream requests. Any guest-supplied Authorization / X-Fusebox-Token header is
// stripped and overwritten, so the microVM never possesses FUSEBOX_TOKEN.
type VsockTunnelBridgeConfig struct {
	VsockUDS          string        // Base Firecracker vsock UDS path
	Port              uint32        // Guest->host vsock port (default DefaultVsockTunnelPort = 5002)
	UpstreamURL       string        // Upstream Host Agent URL (ws://, wss://, http://, https://)
	HostToken         string        // Bearer token injected strictly on the KVM host side
	DialTimeout       time.Duration // Default 10s
	ReadHeaderTimeout time.Duration // Default 10s
	TLSConfig         *tls.Config
	DialUpstream      func(ctx context.Context, network, addr string) (net.Conn, error)
}

// VsockTunnelBridge listens on <vsock_uds_path>_5002 on the KVM host, accepts HTTP/WebSocket
// upgrade requests from guest vsock CID=2:5002, injects Authorization: Bearer <HostToken>,
// and transparently relays full-duplex WebSocket frames after 101 Switching Protocols.
type VsockTunnelBridge struct {
	listenPath        string
	ln                net.Listener
	upstream          *url.URL
	upstreamAddr      string
	useTLS            bool
	hostToken         string
	dialTimeout       time.Duration
	readHeaderTimeout time.Duration
	tlsConfig         *tls.Config
	dialUpstream      func(ctx context.Context, network, addr string) (net.Conn, error)
	ctx               context.Context
	cancel            context.CancelFunc
	tracker           *connTracker
	wg                sync.WaitGroup
	closeOnce         sync.Once
}

func parseTunnelUpstream(raw string) (*url.URL, string, bool, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, "", false, fmt.Errorf("parse upstream tunnel URL %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	var useTLS bool
	var defaultPort string
	switch scheme {
	case "ws", "http":
		useTLS = false
		defaultPort = "80"
	case "wss", "https":
		useTLS = true
		defaultPort = "443"
	default:
		return nil, "", false, fmt.Errorf("unsupported upstream tunnel scheme %q (expected ws, wss, http, or https)", u.Scheme)
	}
	if u.Host == "" {
		return nil, "", false, fmt.Errorf("upstream tunnel URL %q missing host", raw)
	}
	host := u.Host
	if _, _, splitErr := net.SplitHostPort(host); splitErr != nil {
		host = net.JoinHostPort(u.Hostname(), defaultPort)
	}
	return u, host, useTLS, nil
}

// StartVsockTunnelBridge starts the KVM host-side authenticating WebSocket vsock reverse proxy.
func StartVsockTunnelBridge(cfg VsockTunnelBridgeConfig) (*VsockTunnelBridge, error) {
	port := cfg.Port
	if port == 0 {
		port = DefaultVsockTunnelPort
	}
	listenPath, err := VsockHostPortPath(cfg.VsockUDS, port)
	if err != nil {
		return nil, err
	}
	u, addr, useTLS, err := parseTunnelUpstream(cfg.UpstreamURL)
	if err != nil {
		return nil, err
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}
	readHeaderTimeout := cfg.ReadHeaderTimeout
	if readHeaderTimeout <= 0 {
		readHeaderTimeout = 10 * time.Second
	}

	if err := os.MkdirAll(filepath.Dir(listenPath), 0700); err != nil {
		return nil, fmt.Errorf("create vsock tunnel bridge dir: %w", err)
	}
	_ = os.Remove(listenPath)

	ln, err := net.Listen("unix", listenPath)
	if err != nil {
		return nil, fmt.Errorf("listen vsock tunnel bridge %s: %w", listenPath, err)
	}
	_ = os.Chmod(listenPath, 0600)

	ctx, cancel := context.WithCancel(context.Background())
	b := &VsockTunnelBridge{
		listenPath:        listenPath,
		ln:                ln,
		upstream:          u,
		upstreamAddr:      addr,
		useTLS:            useTLS,
		hostToken:         cfg.HostToken,
		dialTimeout:       dialTimeout,
		readHeaderTimeout: readHeaderTimeout,
		tlsConfig:         cfg.TLSConfig,
		dialUpstream:      cfg.DialUpstream,
		ctx:               ctx,
		cancel:            cancel,
		tracker:           newConnTracker(),
	}
	b.wg.Add(1)
	go b.acceptLoop()
	return b, nil
}

func (b *VsockTunnelBridge) ListenPath() string { return b.listenPath }

func (b *VsockTunnelBridge) acceptLoop() {
	defer b.wg.Done()
	for {
		guestConn, err := b.ln.Accept()
		if err != nil {
			if b.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		b.wg.Add(1)
		go func(gc net.Conn) {
			defer b.wg.Done()
			b.tracker.add(gc)
			defer func() {
				b.tracker.remove(gc)
				_ = gc.Close()
			}()
			b.handleGuestConn(gc)
		}(guestConn)
	}
}

func (b *VsockTunnelBridge) dialUpstreamConn(ctx context.Context) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, b.dialTimeout)
	defer cancel()

	var rawConn net.Conn
	var err error
	if b.dialUpstream != nil {
		rawConn, err = b.dialUpstream(dialCtx, "tcp", b.upstreamAddr)
	} else {
		rawConn, err = (&net.Dialer{Timeout: b.dialTimeout}).DialContext(dialCtx, "tcp", b.upstreamAddr)
	}
	if err != nil {
		return nil, err
	}
	if !b.useTLS {
		return rawConn, nil
	}

	tlsCfg := &tls.Config{ServerName: b.upstream.Hostname()}
	if b.tlsConfig != nil {
		tlsCfg = b.tlsConfig.Clone()
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = b.upstream.Hostname()
		}
	}
	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(dialCtx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return tlsConn, nil
}

func writeSimpleHTTPResponse(w io.Writer, statusCode int, body string) {
	statusText := http.StatusText(statusCode)
	_, _ = fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		statusCode, statusText, len(body), body)
}

func (b *VsockTunnelBridge) handleGuestConn(guestConn net.Conn) {
	_ = guestConn.SetReadDeadline(time.Now().Add(b.readHeaderTimeout))
	guestBR := bufio.NewReader(guestConn)
	req, err := http.ReadRequest(guestBR)
	if err != nil {
		writeSimpleHTTPResponse(guestConn, http.StatusBadRequest, "invalid HTTP request\n")
		return
	}
	_ = guestConn.SetReadDeadline(time.Time{})

	// Security Invariant #1: strip any guest-supplied credentials and inject host token strictly on the KVM host.
	req.Header.Del("Authorization")
	req.Header.Del("X-Fusebox-Token")
	req.Header.Del("Proxy-Authorization")
	if b.hostToken != "" {
		req.Header.Set("Authorization", "Bearer "+b.hostToken)
	}
	req.Host = b.upstream.Host
	if (req.URL.Path == "" || req.URL.Path == "/") && b.upstream.Path != "" {
		req.URL.Path = b.upstream.Path
	}

	upConn, err := b.dialUpstreamConn(b.ctx)
	if err != nil {
		writeSimpleHTTPResponse(guestConn, http.StatusBadGateway, "upstream tunnel unavailable\n")
		return
	}
	b.tracker.add(upConn)
	defer func() {
		b.tracker.remove(upConn)
		_ = upConn.Close()
	}()

	if err := req.Write(upConn); err != nil {
		writeSimpleHTTPResponse(guestConn, http.StatusBadGateway, "failed to forward tunnel request\n")
		return
	}

	_ = upConn.SetReadDeadline(time.Now().Add(b.readHeaderTimeout))
	upBR := bufio.NewReader(upConn)
	resp, err := http.ReadResponse(upBR, req)
	if err != nil {
		writeSimpleHTTPResponse(guestConn, http.StatusBadGateway, "invalid upstream tunnel response\n")
		return
	}
	_ = upConn.SetReadDeadline(time.Time{})

	if resp.StatusCode == http.StatusSwitchingProtocols {
		// Write exact 101 Switching Protocols response head without consuming upgraded stream bytes.
		var head bytes.Buffer
		status := resp.Status
		codePrefix := strconv.Itoa(resp.StatusCode)
		if !strings.HasPrefix(status, codePrefix) {
			status = fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
		}
		fmt.Fprintf(&head, "HTTP/%d.%d %s\r\n", resp.ProtoMajor, resp.ProtoMinor, status)
		_ = resp.Header.Write(&head)
		head.WriteString("\r\n")
		if _, err := guestConn.Write(head.Bytes()); err != nil {
			return
		}

		// Relay full-duplex WebSocket frames preserving any bytes already buffered in guestBR/upBR.
		relayBidirectional(
			&bufferedConn{Conn: guestConn, r: guestBR},
			&bufferedConn{Conn: upConn, r: upBR},
		)
		return
	}

	defer resp.Body.Close()
	_ = resp.Write(guestConn)
}

func (b *VsockTunnelBridge) Close() error {
	var err error
	b.closeOnce.Do(func() {
		b.cancel()
		err = b.ln.Close()
		b.tracker.closeAll()
		b.wg.Wait()
		_ = os.Remove(b.listenPath)
	})
	return err
}

// TunnelLoopbackRelayConfig configures the optional guest-side loopback TCP -> AF_VSOCK
// relay so guest fusebox-fused can dial ws://127.0.0.1:8765/v1/tunnel with zero guest NICs
// and zero knowledge of FUSEBOX_TOKEN.
type TunnelLoopbackRelayConfig struct {
	ListenAddr string // e.g. "127.0.0.1:8765"
	HostCID    uint32 // Default VsockHostCID (2)
	HostPort   uint32 // Default DefaultVsockTunnelPort (5002)
	DialHost   func(ctx context.Context) (net.Conn, error)
}

// TunnelLoopbackRelay listens on a guest loopback TCP address and relays raw streams
// bidirectionally to AF_VSOCK(HostCID, HostPort).
type TunnelLoopbackRelay struct {
	ln        net.Listener
	dialHost  func(ctx context.Context) (net.Conn, error)
	ctx       context.Context
	cancel    context.CancelFunc
	tracker   *connTracker
	wg        sync.WaitGroup
	closeOnce sync.Once
}

// StartTunnelLoopbackRelay binds ListenAddr on guest loopback and starts relaying TCP
// connections to the host's VsockTunnelBridge over AF_VSOCK.
func StartTunnelLoopbackRelay(cfg TunnelLoopbackRelayConfig) (*TunnelLoopbackRelay, error) {
	listenAddr := strings.TrimSpace(cfg.ListenAddr)
	if listenAddr == "" {
		return nil, fmt.Errorf("TunnelLoopbackRelay requires ListenAddr (e.g. 127.0.0.1:8765)")
	}
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid tunnel listen addr %q: %w", listenAddr, err)
	}
	if host != "localhost" {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return nil, fmt.Errorf("tunnel loopback relay must bind only to a loopback address, got %q", listenAddr)
		}
	}

	hostCID := cfg.HostCID
	if hostCID == 0 {
		hostCID = VsockHostCID
	}
	hostPort := cfg.HostPort
	if hostPort == 0 {
		hostPort = DefaultVsockTunnelPort
	}
	dialHost := cfg.DialHost
	if dialHost == nil {
		dialHost = func(_ context.Context) (net.Conn, error) {
			return DialVsock(hostCID, hostPort)
		}
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen guest tunnel loopback %s: %w", listenAddr, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	r := &TunnelLoopbackRelay{
		ln:       ln,
		dialHost: dialHost,
		ctx:      ctx,
		cancel:   cancel,
		tracker:  newConnTracker(),
	}
	r.wg.Add(1)
	go r.acceptLoop()
	return r, nil
}

func (r *TunnelLoopbackRelay) Addr() net.Addr { return r.ln.Addr() }

func (r *TunnelLoopbackRelay) acceptLoop() {
	defer r.wg.Done()
	for {
		clientConn, err := r.ln.Accept()
		if err != nil {
			if r.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		r.wg.Add(1)
		go func(cc net.Conn) {
			defer r.wg.Done()
			r.tracker.add(cc)
			defer func() {
				r.tracker.remove(cc)
				_ = cc.Close()
			}()

			hostConn, err := r.dialHost(r.ctx)
			if err != nil {
				return
			}
			r.tracker.add(hostConn)
			defer func() {
				r.tracker.remove(hostConn)
				_ = hostConn.Close()
			}()

			relayBidirectional(cc, hostConn)
		}(clientConn)
	}
}

func (r *TunnelLoopbackRelay) Close() error {
	var err error
	r.closeOnce.Do(func() {
		r.cancel()
		err = r.ln.Close()
		r.tracker.closeAll()
		r.wg.Wait()
	})
	return err
}
