package agent_test

import (
	"context"
	"crypto/tls"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devlink123/fuse-box/internal/agent"
	"github.com/devlink123/fuse-box/internal/fusefs"
	"github.com/devlink123/fuse-box/internal/pathmap"
	"github.com/devlink123/fuse-box/internal/policy"
	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/devlink123/fuse-box/internal/transport"
)

// TestRelayMultiWorkspaceAndMultiSessionEndToEnd exercises two real Agents connecting over TLS
// with pinned fingerprint to a single Relay, and three real fusefs.Controllers (two concurrent
// sessions on repo-a + one on repo-b) running file I/O and push-down exec simultaneously.
func TestRelayMultiWorkspaceAndMultiSessionEndToEnd(t *testing.T) {
	certDir := t.TempDir()
	cert, fp, err := transport.LoadOrCreateListenCert(certDir)
	if err != nil {
		t.Fatalf("LoadOrCreateListenCert: %v", err)
	}

	relay, err := transport.NewRelay(transport.RelayConfig{
		AgentListenAddr:  "127.0.0.1:0",
		AttachListenAddr: "127.0.0.1:0",
		AuthToken:        "relay-e2e-token",
		AgentTLSConfig:   &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		PingInterval:     -1,
	})
	if err != nil {
		t.Fatalf("NewRelay: %v", err)
	}
	agentAddr, attachAddr, err := relay.Start()
	if err != nil {
		t.Fatalf("relay.Start: %v", err)
	}
	defer relay.Close()

	rootA := t.TempDir()
	rootB := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootA, "who.txt"), []byte("workspace-A"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootB, "who.txt"), []byte("workspace-B"), 0o644); err != nil {
		t.Fatal(err)
	}

	startAgent := func(root, device, workspace string) (*agent.Agent, context.CancelFunc) {
		mapper, err := pathmap.NewMapper(pathmap.DefaultHostConfig(root))
		if err != nil {
			t.Fatalf("NewMapper: %v", err)
		}
		polCfg := policy.DefaultConfig()
		polCfg.HostRoot = mapper.HostRoot()
		ag, err := agent.New(agent.Config{
			AuthToken: "relay-e2e-token",
			Mapper:    mapper,
			Policy:    policy.NewEngine(polCfg, nil),
		})
		if err != nil {
			t.Fatalf("agent.New: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			_ = ag.Connect(ctx, transport.ReverseDialerConfig{
				URL:         "wss://" + agentAddr + protocol.RelayAgentPath,
				DeviceID:    device,
				WorkspaceID: workspace,
				Security: transport.DialSecurity{
					Fingerprint: fp,
				},
			})
		}()
		return ag, cancel
	}

	agA, cancelA := startAgent(rootA, "pc-1", "repo-a")
	defer func() { cancelA(); _ = agA.Close() }()
	agB, cancelB := startAgent(rootB, "pc-1", "repo-b")
	defer func() { cancelB(); _ = agB.Close() }()

	// Wait until both agents are online in the relay.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		list := relay.ListTargets()
		if len(list) == 2 && list[0].State == "online" && list[1].State == "online" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := relay.ListTargets(); len(got) != 2 {
		t.Fatalf("expected 2 online relay targets, got %+v", got)
	}

	newCtrl := func(sessionID, target string) *fusefs.Controller {
		ctrl := fusefs.NewController(fusefs.ControllerConfig{
			ServerURL: "ws://" + attachAddr + protocol.RelayAttachPath + "?target=" + target,
			AuthToken: "relay-e2e-token",
			SessionID: sessionID,
		})
		if err := ctrl.Connect(context.Background()); err != nil {
			t.Fatalf("controller %s connect %s: %v", sessionID, target, err)
		}
		return ctrl
	}

	ctrlA1 := newCtrl("sess-a1", "pc-1/repo-a")
	defer ctrlA1.Close()
	ctrlA2 := newCtrl("sess-a2", "pc-1/repo-a")
	defer ctrlA2.Close()
	ctrlB := newCtrl("sess-b1", "pc-1/repo-b")
	defer ctrlB.Close()

	// Verify workspace isolation first.
	for name, tc := range map[string]struct {
		ctrl *fusefs.Controller
		want string
	}{
		"A1": {ctrlA1, "workspace-A"},
		"A2": {ctrlA2, "workspace-A"},
		"B1": {ctrlB, "workspace-B"},
	} {
		var readResp protocol.ReadAllResponse
		err := tc.ctrl.Client().Call(context.Background(), tc.ctrl.SessionID(), "", protocol.MethodFSReadAll, protocol.ReadAllRequest{
			Path:     "/who.txt",
			MaxBytes: 64 * 1024,
		}, &readResp)
		if err != nil || string(readResp.Data) != tc.want {
			t.Fatalf("%s read who.txt: got %q err=%v, want %q", name, string(readResp.Data), err, tc.want)
		}
	}

	// Verify two concurrent sessions on the SAME workspace run independent push-down execs with zero cross-talk.
	runEcho := func(ctrl *fusefs.Controller, msg string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var req protocol.ExecStartRequest
		if runtime.GOOS == "windows" {
			req = protocol.ExecStartRequest{
				Command: "cmd /c echo " + msg,
				Argv:    []string{"cmd", "/c", "echo", msg},
				Shell:   "none",
				Cwd:     "/workspace",
			}
		} else {
			req = protocol.ExecStartRequest{
				Command: "echo " + msg,
				Argv:    []string{"echo", msg},
				Shell:   "none",
				Cwd:     "/workspace",
			}
		}
		var startResp protocol.ExecStartResponse
		if err := ctrl.Client().Call(ctx, ctrl.SessionID(), "idem-"+msg, protocol.MethodExecStart, req, &startResp); err != nil {
			return "", err
		}
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			var st protocol.ExecStatusResponse
			if err := ctrl.Client().Call(ctx, ctrl.SessionID(), "", protocol.MethodExecStatus, protocol.ExecStatusRequest{ExecID: startResp.ExecID}, &st); err == nil && !st.Running {
				var logs protocol.ExecLogsResponse
				if lErr := ctrl.Client().Call(ctx, ctrl.SessionID(), "", protocol.MethodExecLogs, protocol.ExecLogsRequest{ExecID: startResp.ExecID, TailBytes: 4096}, &logs); lErr != nil {
					return "", lErr
				}
				return strings.TrimSpace(string(logs.Stdout)), nil
			}
			time.Sleep(20 * time.Millisecond)
		}
		return "", context.DeadlineExceeded
	}

	var wg sync.WaitGroup
	var out1, out2 string
	var err1, err2 error
	wg.Add(2)
	go func() {
		defer wg.Done()
		out1, err1 = runEcho(ctrlA1, "from-session-a1")
	}()
	go func() {
		defer wg.Done()
		out2, err2 = runEcho(ctrlA2, "from-session-a2")
	}()
	wg.Wait()

	if err1 != nil || !strings.Contains(out1, "from-session-a1") || strings.Contains(out1, "from-session-a2") {
		t.Fatalf("sess-a1 exec mismatch: out=%q err=%v", out1, err1)
	}
	if err2 != nil || !strings.Contains(out2, "from-session-a2") || strings.Contains(out2, "from-session-a1") {
		t.Fatalf("sess-a2 exec mismatch: out=%q err=%v", out2, err2)
	}
}
