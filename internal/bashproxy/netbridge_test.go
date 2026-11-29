package bashproxy

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestParseNetBridgeSpec(t *testing.T) {
	sp, err := ParseNetBridgeSpec("127.0.0.1:18080=/opt/fusebox/run/ai-proxy.sock")
	if err != nil {
		t.Fatalf("valid spec rejected: %v", err)
	}
	if sp.ListenAddr != "127.0.0.1:18080" || sp.UnixSock != "/opt/fusebox/run/ai-proxy.sock" {
		t.Fatalf("unexpected spec: %+v", sp)
	}

	for _, bad := range []string{
		"",
		"no-equals",
		"0.0.0.0:8080=/opt/fusebox/run/a.sock",
		"192.168.1.5:8080=/opt/fusebox/run/a.sock",
		"127.0.0.1:8080=",
	} {
		if _, err := ParseNetBridgeSpec(bad); err == nil {
			t.Errorf("expected error for invalid net-bridge spec %q", bad)
		}
	}
}

func TestBridgeTCPToUnixRoundTrip(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "echo.sock")
	uLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Skipf("unix socket unavailable: %v", err)
	}
	defer uLn.Close()
	defer os.Remove(sockPath)

	go func() {
		conn, err := uLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()

	tLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tLn.Close()

	go func() {
		conn, err := tLn.Accept()
		if err != nil {
			return
		}
		bridgeTCPToUnix(conn, sockPath)
	}()

	c, err := net.Dial("tcp", tLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	msg := "hello-over-unix-bridge"
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != msg {
		t.Fatalf("got %q want %q", string(got), msg)
	}
}
