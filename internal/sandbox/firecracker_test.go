package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/gorilla/websocket"
)

func testFirecrackerSpec(t *testing.T) SessionSpec {
	t.Helper()
	return SessionSpec{
		SessionID:       "sess-fc-test",
		SessionStateDir: t.TempDir(),
		GuestWorkspace:  "/workspace",
		KernelImagePath: "/var/lib/fc/vmlinux",
		RootfsImagePath: "/var/lib/fc/rootfs.ext4",
		FirecrackerBin:  "/opt/fc/firecracker",
		JailerBin:       "/opt/fc/jailer",
		HostMetrics:     protocol.HostMetrics{Hostname: "fc-dev"},
	}
}

func shortTestDir(t *testing.T, prefix string) string {
	t.Helper()
	dir, err := os.MkdirTemp(shortSocketRootDir(), prefix)
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestFirecrackerLaunchUsesJailerArgv(t *testing.T) {
	spec := testFirecrackerSpec(t)
	launch, err := BuildFirecrackerLaunch(spec)
	if err != nil {
		t.Fatalf("BuildFirecrackerLaunch: %v", err)
	}
	if launch.Bin != spec.JailerBin {
		t.Fatalf("launch binary %q is not jailer %q — Start would discard jailer argv", launch.Bin, spec.JailerBin)
	}
	if launch.Bin == spec.FirecrackerBin {
		t.Fatal("Start must not launch firecracker directly")
	}

	sep := -1
	for i, a := range launch.Args {
		if a == "--" {
			sep = i
			break
		}
	}
	if sep < 0 {
		t.Fatalf("jailer argv missing -- separator: %v", launch.Args)
	}
	before := strings.Join(launch.Args[:sep], " ")
	after := strings.Join(launch.Args[sep+1:], " ")
	for _, want := range []string{"--id " + spec.SessionID, "--exec-file " + spec.FirecrackerBin, "--chroot-base-dir"} {
		if !strings.Contains(before, want) {
			t.Fatalf("jailer flags missing %q before --: %s", want, before)
		}
	}
	if strings.Contains(before, "--api-sock") || strings.Contains(before, "--config-file") {
		t.Fatalf("firecracker flags leaked into jailer args: %s", before)
	}
	if !strings.Contains(after, "--api-sock") || !strings.Contains(after, "--config-file") {
		t.Fatalf("firecracker flags missing after --: %s", after)
	}
	if !strings.HasPrefix(launch.APISock, launch.JailRoot) || !strings.HasPrefix(launch.VsockUDS, launch.JailRoot) {
		t.Fatalf("host sockets must live in jail root: api=%s vsock=%s root=%s", launch.APISock, launch.VsockUDS, launch.JailRoot)
	}
}

func TestFirecrackerRootfsDriveIsReadOnlyWithScratch(t *testing.T) {
	spec := testFirecrackerSpec(t)
	cfg, _ := BuildFirecrackerConfig(spec)
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"is_read_only":true`)) {
		t.Fatalf("serialized config has no read-only drive: %s", raw)
	}

	var root, scratch *FCDrive
	for i := range cfg.Drives {
		d := &cfg.Drives[i]
		switch {
		case d.IsRootDevice || d.DriveID == "rootfs":
			root = d
		case d.DriveID == "scratch":
			scratch = d
		}
	}
	if root == nil {
		t.Fatalf("missing rootfs drive: %+v", cfg.Drives)
	}
	if !root.IsReadOnly {
		t.Fatal("rootfs drive must be read-only")
	}
	if !root.IsRootDevice {
		t.Fatal("rootfs drive must be the root device")
	}
	if scratch == nil {
		t.Fatal("missing writable scratch drive")
	}
	if scratch.IsReadOnly {
		t.Fatal("scratch drive must be writable")
	}
	if scratch.IsRootDevice {
		t.Fatal("scratch drive must not be the root device")
	}

	launch, err := BuildFirecrackerLaunch(spec)
	if err != nil {
		t.Fatal(err)
	}
	if launch.ShortDir != "" {
		t.Cleanup(func() { _ = os.RemoveAll(launch.ShortDir) })
	}
	if err := os.MkdirAll(launch.JailRoot, 0755); err != nil {
		t.Fatal(err)
	}
	body, err := json.MarshalIndent(launch.Config, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(launch.ConfigPath, body, 0600); err != nil {
		t.Fatal(err)
	}
	onDisk, err := os.ReadFile(launch.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	var diskCfg FirecrackerVMConfig
	if err := json.Unmarshal(onDisk, &diskCfg); err != nil {
		t.Fatal(err)
	}
	if len(diskCfg.Drives) < 2 || !diskCfg.Drives[0].IsReadOnly || diskCfg.Drives[1].IsReadOnly {
		t.Fatalf("written firecracker-config.json left rootfs writable or omitted scratch: %s", onDisk)
	}
}

func TestFirecrackerExecCapturesStdoutStderr(t *testing.T) {
	dir := shortTestDir(t, "fbx-exec-")
	sockPath := filepath.Join(dir, "fc.vsock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	errCh := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		line, err := br.ReadString('\n')
		if err != nil {
			errCh <- err
			return
		}
		if !strings.HasPrefix(line, "CONNECT 5000") {
			errCh <- fmt.Errorf("expected CONNECT 5000, got %q", line)
			return
		}
		if _, err := fmt.Fprintf(conn, "OK 1073741824\n"); err != nil {
			errCh <- err
			return
		}
		var req firecrackerExecRequest
		if err := json.NewDecoder(br).Decode(&req); err != nil {
			errCh <- err
			return
		}
		if got := strings.Join(req.Command, " "); got != "echo hello" {
			errCh <- fmt.Errorf("guest command %q", got)
			return
		}
		if _, leaked := req.Env["FUSEBOX_TOKEN"]; leaked {
			errCh <- fmt.Errorf("FUSEBOX_TOKEN leaked into guest exec env")
			return
		}
		errCh <- json.NewEncoder(conn).Encode(firecrackerExecResponse{
			ExitCode: 0,
			Stdout:   "hello from guest stdout\n",
			Stderr:   "warn from guest stderr\n",
		})
	}()

	inst := &firecrackerInstance{id: "exec-out", vsock: sockPath}
	var stdout, stderr bytes.Buffer
	rc, err := inst.Exec(context.Background(), ExecRequest{
		Command: []string{"echo", "hello"},
		Cwd:     "/workspace",
		Env: map[string]string{
			"FUSEBOX_TOKEN": "must-never-cross-into-guest",
			"SAFE_VAR":      "ok",
		},
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if rc != 0 {
		t.Fatalf("exit %d", rc)
	}
	if stdout.String() != "hello from guest stdout\n" {
		t.Fatalf("stdout dropped: %q", stdout.String())
	}
	if stderr.String() != "warn from guest stderr\n" {
		t.Fatalf("stderr dropped: %q", stderr.String())
	}
	if err := <-errCh; err != nil {
		t.Fatalf("mock guest: %v", err)
	}
}

func TestFirecrackerGuestCommandReturnsOutput(t *testing.T) {
	echo, err := exec.LookPath("echo")
	if err != nil {
		t.Skip("echo not in PATH")
	}
	resp := runFirecrackerGuestCommand(firecrackerExecRequest{
		Command: []string{echo, "guest-stdout-ok"},
	})
	if resp.ExitCode != 0 {
		t.Fatalf("exit %d stderr=%q", resp.ExitCode, resp.Stderr)
	}
	if !strings.Contains(resp.Stdout, "guest-stdout-ok") {
		t.Fatalf("guest handler dropped stdout: %q", resp.Stdout)
	}
}

func TestFirecrackerVsockControlBridgeAndGuestRelayE2E(t *testing.T) {
	dir := shortTestDir(t, "fbx-ctrl-")
	hostCtrlSock := filepath.Join(dir, "host-ctrl.sock")
	vsockUDS := filepath.Join(dir, "fc.vsock")
	guestCtrlSock := filepath.Join(dir, "guest-ctrl.sock")

	type ctrlReq struct {
		Op      string `json:"op"`
		Command string `json:"command,omitempty"`
		Tag     string `json:"tag,omitempty"`
	}
	type ctrlFrame struct {
		Kind     string `json:"kind"`
		Data     []byte `json:"data,omitempty"`
		ExitCode int    `json:"exit_code,omitempty"`
		Message  string `json:"message,omitempty"`
	}

	// 1. Start mock host Controller Unix socket server supporting streaming JSON-RPC and EOF-framed half-close.
	hostLn, err := net.Listen("unix", hostCtrlSock)
	if err != nil {
		t.Fatalf("listen host control sock: %v", err)
	}
	defer hostLn.Close()

	go func() {
		for {
			c, aErr := hostLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				line, rErr := br.ReadBytes('\n')
				if rErr != nil {
					return
				}
				var req ctrlReq
				if err := json.Unmarshal(line, &req); err != nil {
					return
				}
				switch req.Op {
				case "sys_snapshot":
					_ = json.NewEncoder(conn).Encode(ctrlFrame{
						Kind:    "snapshot",
						Message: "host-metrics-ok:" + req.Tag,
					})
				case "exec_run":
					_ = json.NewEncoder(conn).Encode(ctrlFrame{Kind: "stdout", Data: []byte("out:" + req.Command + "\n")})
					_ = json.NewEncoder(conn).Encode(ctrlFrame{Kind: "stderr", Data: []byte("err:" + req.Tag + "\n")})
					_ = json.NewEncoder(conn).Encode(ctrlFrame{Kind: "exit", ExitCode: 0})
				case "eof_echo":
					// Explicitly blocks reading until guest half-closes (CloseWrite) -> proves EOF propagation!
					rest, _ := io.ReadAll(br)
					_ = json.NewEncoder(conn).Encode(ctrlFrame{
						Kind:    "echo_done",
						Message: "after-eof:" + strings.TrimSpace(string(rest)),
					})
				}
			}(c)
		}
	}()

	// 2. Start KVM host-side VsockControlBridge on <vsockUDS>_5001.
	bridge, err := StartVsockControlBridge(VsockControlBridgeConfig{
		VsockUDS:        vsockUDS,
		Port:            DefaultVsockControlPort,
		HostControlSock: hostCtrlSock,
	})
	if err != nil {
		t.Fatalf("StartVsockControlBridge: %v", err)
	}
	wantBridgePath := vsockUDS + "_5001"
	if bridge.ListenPath() != wantBridgePath {
		t.Fatalf("bridge listen path = %q, want %q", bridge.ListenPath(), wantBridgePath)
	}

	// 3. Start guest-side ControlSocketRelay with injectable DialHost dialing <vsockUDS>_5001
	//    (simulating Firecracker's exact guest AF_VSOCK(CID=2, Port=5001) -> host UDS translation).
	relay, err := StartControlSocketRelay(ControlSocketRelayConfig{
		ListenSock: guestCtrlSock,
		HostCID:    VsockHostCID,
		HostPort:   DefaultVsockControlPort,
		DialHost: func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", wantBridgePath)
		},
	})
	if err != nil {
		_ = bridge.Close()
		t.Fatalf("StartControlSocketRelay: %v", err)
	}

	// 4. Concurrent multi-request proxy-bash JSON-RPC round-trips.
	const workers = 8
	var wg sync.WaitGroup
	errCh := make(chan error, workers*2)
	for i := 0; i < workers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			tag := fmt.Sprintf("w-%d", i)

			// 4a. sys_snapshot request
			c1, err := net.DialTimeout("unix", guestCtrlSock, 3*time.Second)
			if err != nil {
				errCh <- fmt.Errorf("dial guest ctrl sock (snapshot %d): %w", i, err)
				return
			}
			_ = c1.SetDeadline(time.Now().Add(5 * time.Second))
			if err := json.NewEncoder(c1).Encode(ctrlReq{Op: "sys_snapshot", Tag: tag}); err != nil {
				_ = c1.Close()
				errCh <- err
				return
			}
			var snap ctrlFrame
			if err := json.NewDecoder(c1).Decode(&snap); err != nil {
				_ = c1.Close()
				errCh <- fmt.Errorf("decode snapshot %d: %w", i, err)
				return
			}
			_ = c1.Close()
			if snap.Message != "host-metrics-ok:"+tag {
				errCh <- fmt.Errorf("worker %d snapshot mismatch: %q", i, snap.Message)
				return
			}

			// 4b. streaming exec_run request
			c2, err := net.DialTimeout("unix", guestCtrlSock, 3*time.Second)
			if err != nil {
				errCh <- fmt.Errorf("dial guest ctrl sock (exec %d): %w", i, err)
				return
			}
			defer c2.Close()
			_ = c2.SetDeadline(time.Now().Add(5 * time.Second))
			cmdStr := fmt.Sprintf("git status --worker=%d", i)
			if err := json.NewEncoder(c2).Encode(ctrlReq{Op: "exec_run", Command: cmdStr, Tag: tag}); err != nil {
				errCh <- err
				return
			}
			sc := bufio.NewScanner(c2)
			var gotOut, gotErr string
			var gotExit bool
			for sc.Scan() {
				var fr ctrlFrame
				if err := json.Unmarshal(sc.Bytes(), &fr); err != nil {
					errCh <- err
					return
				}
				switch fr.Kind {
				case "stdout":
					gotOut += string(fr.Data)
				case "stderr":
					gotErr += string(fr.Data)
				case "exit":
					gotExit = true
					if fr.ExitCode != 0 {
						errCh <- fmt.Errorf("worker %d unexpected exit %d", i, fr.ExitCode)
						return
					}
				}
			}
			if !gotExit || gotOut != "out:"+cmdStr+"\n" || gotErr != "err:"+tag+"\n" {
				errCh <- fmt.Errorf("worker %d exec mismatch: exit=%v out=%q err=%q", i, gotExit, gotOut, gotErr)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}

	// 5. Explicit half-close (CloseWrite) EOF framing verification.
	hcConn, err := net.DialTimeout("unix", guestCtrlSock, 3*time.Second)
	if err != nil {
		t.Fatalf("dial half-close test: %v", err)
	}
	defer hcConn.Close()
	_ = hcConn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := json.NewEncoder(hcConn).Encode(ctrlReq{Op: "eof_echo"}); err != nil {
		t.Fatalf("write eof_echo header: %v", err)
	}
	if _, err := io.WriteString(hcConn, "half-close-payload-12345"); err != nil {
		t.Fatalf("write eof_echo payload: %v", err)
	}
	unixConn, ok := hcConn.(*net.UnixConn)
	if !ok {
		t.Fatalf("expected *net.UnixConn, got %T", hcConn)
	}
	if err := unixConn.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	var echoResp ctrlFrame
	if err := json.NewDecoder(hcConn).Decode(&echoResp); err != nil {
		t.Fatalf("decode response after CloseWrite (half-close broken?): %v", err)
	}
	if echoResp.Kind != "echo_done" || echoResp.Message != "after-eof:half-close-payload-12345" {
		t.Fatalf("unexpected half-close response: %+v", echoResp)
	}

	// 6. Verify clean teardown removes both bridge and guest sockets.
	if err := relay.Close(); err != nil {
		t.Fatalf("relay.Close: %v", err)
	}
	if err := bridge.Close(); err != nil {
		t.Fatalf("bridge.Close: %v", err)
	}
	if _, err := os.Stat(wantBridgePath); !os.IsNotExist(err) {
		t.Fatalf("expected bridge socket %s removed after Close", wantBridgePath)
	}
	if _, err := os.Stat(guestCtrlSock); !os.IsNotExist(err) {
		t.Fatalf("expected guest socket %s removed after Close", guestCtrlSock)
	}
}

func TestFirecrackerVsockTunnelBridgeWebSocketAndAuthInjection(t *testing.T) {
	const hostSecret = "host-only-super-secret-token-98765"

	upgrader := websocket.Upgrader{
		Subprotocols: []string{protocol.Subprotocol},
		CheckOrigin:  func(_ *http.Request) bool { return true },
	}

	var mu sync.Mutex
	var observedAuth string
	var observedXToken string
	var observedProxyAuth string
	var observedSubproto string

	mux := http.NewServeMux()
	mux.HandleFunc(protocol.TunnelPath, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		observedAuth = r.Header.Get("Authorization")
		observedXToken = r.Header.Get("X-Fusebox-Token")
		observedProxyAuth = r.Header.Get("Proxy-Authorization")
		observedSubproto = r.Header.Get("Sec-WebSocket-Protocol")
		mu.Unlock()

		if r.Header.Get("Authorization") != "Bearer "+hostSecret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("X-Fusebox-Token") != "" || r.Header.Get("Proxy-Authorization") != "" {
			http.Error(w, "unexpected guest auth header leaked", http.StatusBadRequest)
			return
		}

		wsConn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer wsConn.Close()
		for {
			mt, data, err := wsConn.ReadMessage()
			if err != nil {
				return
			}
			reply := append([]byte("host-ack:"), data...)
			if err := wsConn.WriteMessage(mt, reply); err != nil {
				return
			}
		}
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	})

	upstreamSrv := httptest.NewServer(mux)
	defer upstreamSrv.Close()
	wsUpstreamURL := "ws" + strings.TrimPrefix(upstreamSrv.URL, "http") + protocol.TunnelPath

	dir := shortTestDir(t, "fbx-tun-")
	vsockUDS := filepath.Join(dir, "fc.vsock")

	// 1. Host-side authenticating vsock tunnel reverse proxy (<vsockUDS>_5002).
	tunnelBridge, err := StartVsockTunnelBridge(VsockTunnelBridgeConfig{
		VsockUDS:    vsockUDS,
		Port:        DefaultVsockTunnelPort,
		UpstreamURL: wsUpstreamURL,
		HostToken:   hostSecret,
	})
	if err != nil {
		t.Fatalf("StartVsockTunnelBridge: %v", err)
	}
	wantTunnelSock := vsockUDS + "_5002"
	if tunnelBridge.ListenPath() != wantTunnelSock {
		t.Fatalf("tunnel bridge listen path = %q, want %q", tunnelBridge.ListenPath(), wantTunnelSock)
	}

	// 2. Guest-side loopback TCP -> host vsock relay (zero NICs inside microVM).
	guestRelay, err := StartTunnelLoopbackRelay(TunnelLoopbackRelayConfig{
		ListenAddr: "127.0.0.1:0",
		HostCID:    VsockHostCID,
		HostPort:   DefaultVsockTunnelPort,
		DialHost: func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", wantTunnelSock)
		},
	})
	if err != nil {
		_ = tunnelBridge.Close()
		t.Fatalf("StartTunnelLoopbackRelay: %v", err)
	}

	// 3. Guest dials loopback WebSocket WITHOUT knowing hostSecret and attempts header spoofing.
	guestHeaders := http.Header{}
	guestHeaders.Set("Authorization", "Bearer guest-spoofed-token")
	guestHeaders.Set("X-Fusebox-Token", "guest-spoofed-x-token")
	guestHeaders.Set("Proxy-Authorization", "Basic ZXZpbDpndWVzdA==")

	dialer := websocket.Dialer{
		Subprotocols:     []string{protocol.Subprotocol},
		HandshakeTimeout: 5 * time.Second,
	}
	guestWSURL := fmt.Sprintf("ws://%s%s", guestRelay.Addr().String(), protocol.TunnelPath)
	wsConn, resp, err := dialer.Dial(guestWSURL, guestHeaders)
	if err != nil {
		t.Fatalf("guest websocket dial via vsock tunnel bridge failed: %v", err)
	}
	defer wsConn.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 Switching Protocols, got %d", resp.StatusCode)
	}
	if wsConn.Subprotocol() != protocol.Subprotocol {
		t.Fatalf("expected negotiated subprotocol %q, got %q", protocol.Subprotocol, wsConn.Subprotocol())
	}

	// Verify host injected real bearer token and stripped all spoofed guest auth headers.
	mu.Lock()
	gotAuth, gotXTok, gotProxyAuth, gotSubproto := observedAuth, observedXToken, observedProxyAuth, observedSubproto
	mu.Unlock()
	if gotAuth != "Bearer "+hostSecret {
		t.Fatalf("host bridge failed to inject Authorization header: got %q", gotAuth)
	}
	if gotXTok != "" {
		t.Fatalf("guest X-Fusebox-Token header was not stripped: %q", gotXTok)
	}
	if gotProxyAuth != "" {
		t.Fatalf("guest Proxy-Authorization header was not stripped: %q", gotProxyAuth)
	}
	if !strings.Contains(gotSubproto, protocol.Subprotocol) {
		t.Fatalf("Sec-WebSocket-Protocol was not forwarded: %q", gotSubproto)
	}

	// Verify bidirectional text and binary WebSocket frames flow cleanly after upgrade.
	for i, msg := range []struct {
		mt   int
		body []byte
	}{
		{websocket.TextMessage, []byte("hello-over-vsock-ws")},
		{websocket.BinaryMessage, []byte{0x00, 0x01, 0x02, 0xfe, 0xff}},
		{websocket.TextMessage, []byte(strings.Repeat("fusebox-frame-", 512))},
	} {
		if err := wsConn.WriteMessage(msg.mt, msg.body); err != nil {
			t.Fatalf("frame %d write: %v", i, err)
		}
		gotMT, gotData, err := wsConn.ReadMessage()
		if err != nil {
			t.Fatalf("frame %d read: %v", i, err)
		}
		want := append([]byte("host-ack:"), msg.body...)
		if gotMT != msg.mt || !bytes.Equal(gotData, want) {
			t.Fatalf("frame %d mismatch: mt=%d len=%d", i, gotMT, len(gotData))
		}
	}
	_ = wsConn.Close()

	// 4. Verify non-101 HTTP passthrough (/healthz) works cleanly through the same bridge.
	httpResp, err := http.Get(fmt.Sprintf("http://%s/healthz", guestRelay.Addr().String()))
	if err != nil {
		t.Fatalf("GET /healthz via vsock bridge: %v", err)
	}
	bodyBytes, _ := io.ReadAll(httpResp.Body)
	_ = httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK || string(bodyBytes) != "ok" {
		t.Fatalf("unexpected /healthz response: status=%d body=%q", httpResp.StatusCode, string(bodyBytes))
	}

	// 5. Security Invariant #1: verify HostTunnelToken NEVER appears in Firecracker launch config or boot_args.
	spec := testFirecrackerSpec(t)
	spec.HostTunnelTarget = wsUpstreamURL
	spec.HostTunnelToken = hostSecret
	launch, err := BuildFirecrackerLaunch(spec)
	if err != nil {
		t.Fatalf("BuildFirecrackerLaunch: %v", err)
	}
	cfgJSON, err := json.Marshal(launch.Config)
	if err != nil {
		t.Fatal(err)
	}
	for label, blob := range map[string]string{
		"boot_args":   launch.Config.BootSource.BootArgs,
		"vm_config":   string(cfgJSON),
		"launch_args": strings.Join(launch.Args, " "),
	} {
		if strings.Contains(blob, hostSecret) || strings.Contains(blob, "FUSEBOX_TOKEN") {
			t.Fatalf("Security Invariant #1 violated: host token leaked into %s: %s", label, blob)
		}
	}

	// 6. Clean teardown removes <vsockUDS>_5002.
	if err := guestRelay.Close(); err != nil {
		t.Fatalf("guestRelay.Close: %v", err)
	}
	if err := tunnelBridge.Close(); err != nil {
		t.Fatalf("tunnelBridge.Close: %v", err)
	}
	if _, err := os.Stat(wantTunnelSock); !os.IsNotExist(err) {
		t.Fatalf("expected tunnel bridge socket %s removed after Close", wantTunnelSock)
	}
}

func TestFirecrackerVsockUnixPathMaxFallback(t *testing.T) {
	deepWorkDir := filepath.Join(
		t.TempDir(),
		"nested-level-01-very-long-directory-segment",
		"nested-level-02-very-long-directory-segment",
		"nested-level-03-very-long-directory-segment",
	)
	if len(deepWorkDir) <= 108 {
		t.Fatalf("expected deepWorkDir > 108 chars, got %d", len(deepWorkDir))
	}

	longSessionID := "sess-very-long-identifier-abcdefghijklmnopqrstuvwxyz-0123456789"

	// 1. Jailed Firecracker launch fallback
	jailedSpec := testFirecrackerSpec(t)
	jailedSpec.SessionStateDir = deepWorkDir
	jailedSpec.SessionID = longSessionID
	jailedLaunch, err := BuildFirecrackerLaunch(jailedSpec)
	if err != nil {
		t.Fatalf("BuildFirecrackerLaunch (jailed): %v", err)
	}
	if jailedLaunch.ShortDir != "" {
		t.Cleanup(func() { _ = os.RemoveAll(jailedLaunch.ShortDir) })
	}
	if len(jailedLaunch.VsockUDS) > maxVsockUDSPathLen {
		t.Fatalf("jailed VsockUDS too long (%d > %d): %q", len(jailedLaunch.VsockUDS), maxVsockUDSPathLen, jailedLaunch.VsockUDS)
	}
	if len(jailedLaunch.VsockUDS+"_5001") > maxUnixSocketPathLen {
		t.Fatalf("jailed VsockUDS_5001 exceeds UNIX_PATH_MAX (%d > %d): %q", len(jailedLaunch.VsockUDS+"_5001"), maxUnixSocketPathLen, jailedLaunch.VsockUDS+"_5001")
	}
	if len(jailedLaunch.APISock) > maxUnixSocketPathLen {
		t.Fatalf("jailed APISock exceeds UNIX_PATH_MAX (%d > %d): %q", len(jailedLaunch.APISock), maxUnixSocketPathLen, jailedLaunch.APISock)
	}

	// 2. Unjailed Firecracker launch fallback
	unjailedSpec := testFirecrackerSpec(t)
	unjailedSpec.SessionStateDir = deepWorkDir
	unjailedSpec.SessionID = longSessionID
	unjailedSpec.JailerBin = ""
	unjailedSpec.AllowUnjailedFirecracker = true
	unjailedLaunch, err := BuildFirecrackerLaunch(unjailedSpec)
	if err != nil {
		t.Fatalf("BuildFirecrackerLaunch (unjailed): %v", err)
	}
	if unjailedLaunch.ShortDir == "" {
		t.Fatalf("expected ShortDir fallback for deep unjailed WorkDir")
	}
	t.Cleanup(func() { _ = os.RemoveAll(unjailedLaunch.ShortDir) })
	if len(unjailedLaunch.VsockUDS) > maxVsockUDSPathLen {
		t.Fatalf("unjailed VsockUDS too long (%d > %d): %q", len(unjailedLaunch.VsockUDS), maxVsockUDSPathLen, unjailedLaunch.VsockUDS)
	}
	if len(unjailedLaunch.VsockUDS+"_5001") > maxUnixSocketPathLen {
		t.Fatalf("unjailed VsockUDS_5001 exceeds UNIX_PATH_MAX (%d > %d): %q", len(unjailedLaunch.VsockUDS+"_5001"), maxUnixSocketPathLen, unjailedLaunch.VsockUDS+"_5001")
	}

	// Prove OS actually accepts binding the fallback <uds>_5001 socket path!
	bridge, err := StartVsockControlBridge(VsockControlBridgeConfig{
		VsockUDS: unjailedLaunch.VsockUDS,
		Port:     DefaultVsockControlPort,
		DialHost: func(context.Context) (net.Conn, error) { return nil, io.EOF },
	})
	if err != nil {
		t.Fatalf("StartVsockControlBridge on fallback path %q failed: %v", unjailedLaunch.VsockUDS, err)
	}
	_ = bridge.Close()

	// 3. Direct VsockHostPortPath validation rejects an overlong raw path cleanly.
	if _, err := VsockHostPortPath(filepath.Join(deepWorkDir, "fc.vsock"), DefaultVsockControlPort); err == nil {
		t.Fatalf("expected VsockHostPortPath to reject >104 byte socket path")
	}
}

func TestFirecrackerZeroNetworkInterfacesAndVirtiofsdLaunch(t *testing.T) {
	spec := testFirecrackerSpec(t)
	spec.VirtiofsdBin = "/usr/libexec/virtiofsd"
	spec.WorkspaceHostMount = filepath.Join(t.TempDir(), "fuse-workspace")
	spec.HostTunnelToken = "host-token-must-not-leak"

	launch, err := BuildFirecrackerLaunch(spec)
	if err != nil {
		t.Fatalf("BuildFirecrackerLaunch: %v", err)
	}
	if launch.ShortDir != "" {
		t.Cleanup(func() { _ = os.RemoveAll(launch.ShortDir) })
	}

	// 1. Explicitly zero guest network interfaces in Firecracker VM config JSON.
	if len(launch.Config.NetworkInterfaces) != 0 {
		t.Fatalf("expected zero network-interfaces, got %+v", launch.Config.NetworkInterfaces)
	}
	rawJSON, err := json.Marshal(launch.Config)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(rawJSON, &parsed); err != nil {
		t.Fatal(err)
	}
	if nics, exists := parsed["network-interfaces"]; exists {
		t.Fatalf("expected network-interfaces omitted/empty for zero-NIC microVM, got %v", nics)
	}

	// 2. Verify virtiofsd launch configuration & boot_args tag.
	if launch.Virtiofsd == nil {
		t.Fatalf("expected Virtiofsd launch configured when VirtiofsdBin/WorkspaceHostMount set")
	}
	if launch.Virtiofsd.Tag != DefaultVirtioFSTag {
		t.Fatalf("expected default virtiofs tag %q, got %q", DefaultVirtioFSTag, launch.Virtiofsd.Tag)
	}
	joined := strings.Join(launch.Virtiofsd.Args, " ")
	for _, want := range []string{
		"--socket-path " + launch.Virtiofsd.SocketPath,
		"--shared-dir " + launch.Virtiofsd.SharedDir,
		"--sandbox namespace",
		"--cache auto",
		"--announce-submounts",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("virtiofsd args missing %q: %s", want, joined)
		}
	}
	if len(launch.Virtiofsd.SocketPath) > maxUnixSocketPathLen {
		t.Fatalf("virtiofsd socket path exceeds UNIX_PATH_MAX: %q", launch.Virtiofsd.SocketPath)
	}
	if !strings.Contains(launch.Config.BootSource.BootArgs, "fusebox.virtiofs_tag=workspace") {
		t.Fatalf("boot_args missing fusebox.virtiofs_tag=workspace: %s", launch.Config.BootSource.BootArgs)
	}
	if strings.Contains(launch.Config.BootSource.BootArgs, spec.HostTunnelToken) {
		t.Fatalf("HostTunnelToken leaked into boot_args")
	}

	// 3. Direct BuildVirtiofsdLaunch validation tests.
	if _, err := BuildVirtiofsdLaunch(VirtioFSConfig{
		SharedDir:  "/tmp/ws",
		SocketPath: "/tmp/vfs.sock",
		Sandbox:    "invalid",
	}); err == nil {
		t.Fatal("expected error for invalid virtiofsd sandbox mode")
	}
	if _, err := BuildVirtiofsdLaunch(VirtioFSConfig{
		SharedDir:  "/tmp/ws",
		SocketPath: "/tmp/vfs.sock",
		Cache:      "invalid",
	}); err == nil {
		t.Fatal("expected error for invalid virtiofsd cache mode")
	}
}

func TestFirecrackerInstanceStopTearsDownBridges(t *testing.T) {
	dir := shortTestDir(t, "fbx-stop-")
	vsockUDS := filepath.Join(dir, "fc.vsock")

	cb, err := StartVsockControlBridge(VsockControlBridgeConfig{
		VsockUDS: vsockUDS,
		Port:     DefaultVsockControlPort,
		DialHost: func(context.Context) (net.Conn, error) { return nil, io.EOF },
	})
	if err != nil {
		t.Fatalf("StartVsockControlBridge: %v", err)
	}
	tb, err := StartVsockTunnelBridge(VsockTunnelBridgeConfig{
		VsockUDS:    vsockUDS,
		Port:        DefaultVsockTunnelPort,
		UpstreamURL: "ws://127.0.0.1:8765/v1/tunnel",
		HostToken:   "secret",
	})
	if err != nil {
		_ = cb.Close()
		t.Fatalf("StartVsockTunnelBridge: %v", err)
	}

	inst := &firecrackerInstance{
		id:            "stop-test",
		vsock:         vsockUDS,
		shortDir:      dir,
		controlBridge: cb,
		tunnelBridge:  tb,
	}
	if err := inst.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	for _, p := range []string{cb.ListenPath(), tb.ListenPath(), dir} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("expected %s cleaned up by Stop", p)
		}
	}
}
