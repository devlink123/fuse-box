package agent_test

import (
	"context"
	"crypto/tls"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/devlink123/fuse-box/internal/agent"
	"github.com/devlink123/fuse-box/internal/audit"
	"github.com/devlink123/fuse-box/internal/fusefs"
	"github.com/devlink123/fuse-box/internal/pathmap"
	"github.com/devlink123/fuse-box/internal/policy"
	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/devlink123/fuse-box/internal/transport"
)

func TestAgentReverseConnectEndToEndWSSPinnedAndAudit(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "hello.txt"), []byte("from-pc\n"), 0644); err != nil {
		t.Fatal(err)
	}

	mapper, err := pathmap.NewMapper(pathmap.DefaultHostConfig(root))
	if err != nil {
		t.Fatal(err)
	}
	polCfg := policy.DefaultConfig()
	polCfg.HostRoot = mapper.HostRoot()
	polCfg.WorkspacePrefix = mapper.WorkspacePrefix()
	polEngine := policy.NewEngine(polCfg, nil)

	auditPath := filepath.Join(t.TempDir(), "audit.db")
	auditor, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer auditor.Close()

	ag, err := agent.New(agent.Config{
		AuthToken:     "reverse-e2e-token",
		Mapper:        mapper,
		Policy:        polEngine,
		Auditor:       auditor,
		EnableWatcher: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	cert, fp, err := transport.LoadOrCreateListenCert(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := transport.NewReverseListener(transport.ReverseListenerConfig{
		ListenAddr: "127.0.0.1:0",
		AuthToken:  "reverse-e2e-token",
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

	ctrl := fusefs.NewController(fusefs.ControllerConfig{
		Acceptor:       ln,
		SessionID:      "sess-rev-e2e",
		WorkspaceMount: "/workspace",
	})
	defer ctrl.Close()

	dialCtx, dialCancel := context.WithCancel(context.Background())
	dialDone := make(chan error, 1)
	go func() {
		dialDone <- ag.Connect(dialCtx, transport.ReverseDialerConfig{
			URL:      "wss://" + addr + protocol.ReversePath,
			Security: transport.DialSecurity{Fingerprint: fp},
			Backoffs: []time.Duration{0, 20 * time.Millisecond},
		})
	}()
	defer func() {
		dialCancel()
		if err := <-dialDone; err != nil {
			t.Errorf("agent Connect exited with error: %v", err)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := ctrl.Connect(ctx); err != nil {
		t.Fatalf("controller Connect over reverse listener: %v", err)
	}

	// Verify FS read over reverse WSS tunnel.
	var readResp protocol.ReadAllResponse
	if err := ctrl.Client().Call(ctx, ctrl.SessionID(), "", protocol.MethodFSReadAll, protocol.ReadAllRequest{
		Path:     "/hello.txt",
		MaxBytes: 64 * 1024,
	}, &readResp); err != nil {
		t.Fatalf("fs.read_all: %v", err)
	}
	if string(readResp.Data) != "from-pc\n" {
		t.Fatalf("unexpected file content: %q", string(readResp.Data))
	}

	// Verify FS write over reverse WSS tunnel.
	var writeResp protocol.WriteAllResponse
	if err := ctrl.Client().Call(ctx, ctrl.SessionID(), "idem-write", protocol.MethodFSWriteAll, protocol.WriteAllRequest{
		Path: "/written.txt",
		Data: []byte("written-via-reverse"),
		Mode: 0644,
	}, &writeResp); err != nil {
		t.Fatalf("fs.write_all: %v", err)
	}
	diskBytes, err := os.ReadFile(filepath.Join(root, "written.txt"))
	if err != nil || string(diskBytes) != "written-via-reverse" {
		t.Fatalf("disk verify failed: %q err=%v", string(diskBytes), err)
	}

	// Verify push-down exec works over reverse WSS tunnel and audit scrubs host root.
	var execResp protocol.ExecStartResponse
	var cmdReq protocol.ExecStartRequest
	if runtime.GOOS == "windows" {
		cmdReq = protocol.ExecStartRequest{
			Command: `cmd /c echo reverse-exec-ok`,
			Argv:    []string{"cmd", "/c", "echo", "reverse-exec-ok"},
			Shell:   "none",
			Cwd:     "/workspace",
		}
	} else {
		cmdReq = protocol.ExecStartRequest{
			Command: `echo reverse-exec-ok`,
			Argv:    []string{"echo", "reverse-exec-ok"},
			Shell:   "none",
			Cwd:     "/workspace",
		}
	}
	if err := ctrl.Client().Call(ctx, ctrl.SessionID(), "idem-rev-exec", protocol.MethodExecStart, cmdReq, &execResp); err != nil {
		t.Fatalf("exec.start over reverse tunnel: %v", err)
	}
	if execResp.ExecID == "" {
		t.Fatalf("expected non-empty exec_id")
	}

	// Wait for command completion and check SQLite audit log has zero host-root leakage.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var st protocol.ExecStatusResponse
		if err := ctrl.Client().Call(ctx, ctrl.SessionID(), "", protocol.MethodExecStatus, protocol.ExecStatusRequest{ExecID: execResp.ExecID}, &st); err == nil && !st.Running {
			if st.ExitCode != 0 {
				t.Fatalf("exec exited %d", st.ExitCode)
			}
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	events, err := auditor.QueryRecent(ctrl.SessionID(), 100)
	if err != nil {
		t.Fatalf("QueryRecent: %v", err)
	}
	if len(events) == 0 {
		t.Fatalf("expected audit events")
	}
	for _, ev := range events {
		if strings.Contains(ev.Path, root) || strings.Contains(ev.Command, root) || strings.Contains(ev.Error, root) {
			t.Fatalf("host root leaked into audit event: %+v", ev)
		}
	}
}
