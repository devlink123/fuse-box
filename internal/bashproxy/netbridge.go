package bashproxy

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

// NetBridgeSpec pairs a container loopback TCP listen address with a host-mounted Unix socket path.
type NetBridgeSpec struct {
	ListenAddr string // e.g. "127.0.0.1:5173"
	UnixSock   string // e.g. "/opt/fusebox/run/fwd-5173.sock"
}

// ParseNetBridgeSpec parses "127.0.0.1:PORT=/path/to.sock" and enforces loopback-only binding.
func ParseNetBridgeSpec(raw string) (NetBridgeSpec, error) {
	listenAddr, sockPath, ok := strings.Cut(strings.TrimSpace(raw), "=")
	listenAddr = strings.TrimSpace(listenAddr)
	sockPath = strings.TrimSpace(sockPath)
	if !ok || listenAddr == "" || sockPath == "" {
		return NetBridgeSpec{}, fmt.Errorf("invalid net-bridge spec %q (want LISTEN_ADDR=UNIX_SOCK)", raw)
	}
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil || port == "" {
		return NetBridgeSpec{}, fmt.Errorf("invalid net-bridge listen addr %q: %w", listenAddr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return NetBridgeSpec{}, fmt.Errorf("net-bridge listen addr %q must be loopback", listenAddr)
	}
	return NetBridgeSpec{ListenAddr: listenAddr, UnixSock: sockPath}, nil
}

// RunNetBridge runs inside an `--oci-network none` container as PID 1 (via `proxy-bash --net-bridge`),
// bridging container loopback TCP listeners to host Unix sockets mounted read-only under /opt/fusebox/run.
func RunNetBridge(rawSpecs []string, stderr io.Writer) int {
	if len(rawSpecs) == 0 {
		fmt.Fprintln(stderr, "fusebox net-bridge: at least one LISTEN_ADDR=UNIX_SOCK spec is required")
		return 2
	}
	specs := make([]NetBridgeSpec, 0, len(rawSpecs))
	for _, raw := range rawSpecs {
		sp, err := ParseNetBridgeSpec(raw)
		if err != nil {
			fmt.Fprintf(stderr, "fusebox net-bridge: %v\n", err)
			return 2
		}
		specs = append(specs, sp)
	}

	listeners := make([]net.Listener, 0, len(specs))
	closeAll := func() {
		for _, ln := range listeners {
			_ = ln.Close()
		}
	}
	for _, sp := range specs {
		ln, err := net.Listen("tcp", sp.ListenAddr)
		if err != nil {
			closeAll()
			fmt.Fprintf(stderr, "fusebox net-bridge: listen %s: %v\n", sp.ListenAddr, err)
			return 1
		}
		listeners = append(listeners, ln)
	}

	const maxConcurrentBridges = 256
	sem := make(chan struct{}, maxConcurrentBridges)

	var wg sync.WaitGroup
	for i, ln := range listeners {
		sockPath := specs[i].UnixSock
		wg.Add(1)
		go func(l net.Listener, unixSock string) {
			defer wg.Done()
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				select {
				case sem <- struct{}{}:
					go func(c net.Conn) {
						defer func() { <-sem }()
						bridgeTCPToUnix(c, unixSock)
					}(conn)
				default:
					_ = conn.Close()
				}
			}
		}(ln, sockPath)
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	closeAll()
	wg.Wait()
	return 0
}

func bridgeTCPToUnix(tcpConn net.Conn, unixSock string) {
	defer tcpConn.Close()
	unixConn, err := net.DialTimeout("unix", unixSock, 5*time.Second)
	if err != nil {
		return
	}
	defer unixConn.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	go copyHalf(unixConn, tcpConn)
	go copyHalf(tcpConn, unixConn)
	wg.Wait()
}
