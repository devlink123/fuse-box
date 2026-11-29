package agent

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/devlink123/fuse-box/internal/pathmap"
	"github.com/devlink123/fuse-box/internal/policy"
	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/devlink123/fuse-box/internal/transport"
)

func TestRingBufferWrapAndTail(t *testing.T) {
	rb := newRingBuffer(8)
	rb.Write([]byte("abcd"))
	got, trunc := rb.Tail(0)
	if string(got) != "abcd" || trunc {
		t.Fatalf("got %q trunc=%v", got, trunc)
	}

	rb.Write([]byte("efghij")) // total 10 -> keeps "cdefghij"
	got, trunc = rb.Tail(0)
	if string(got) != "cdefghij" || !trunc {
		t.Fatalf("wrap got %q trunc=%v, want cdefghij/true", got, trunc)
	}

	got, trunc = rb.Tail(3)
	if string(got) != "hij" || !trunc {
		t.Fatalf("tail(3) got %q trunc=%v, want hij/true", got, trunc)
	}

	rb.Write([]byte("0123456789ABCDEF")) // larger than cap
	got, trunc = rb.Tail(0)
	if string(got) != "89ABCDEF" || !trunc {
		t.Fatalf("oversize got %q trunc=%v, want 89ABCDEF/true", got, trunc)
	}
}

func TestAgentExecLogsPerExtGuardAndVenvPath(t *testing.T) {
	root := t.TempDir()

	// 1. Seed a 48 KiB .png and a 48 KiB .log to verify per-extension EFBIG limits.
	payload := bytes.Repeat([]byte("A"), 48*1024)
	if err := os.WriteFile(filepath.Join(root, "diagram.png"), payload, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "giant.log"), payload, 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Seed a fake workspace virtualenv directory to verify VIRTUAL_ENV PATH prepend.
	venvBinRel := filepath.Join(".venv", "bin")
	if runtime.GOOS == "windows" {
		venvBinRel = filepath.Join(".venv", "Scripts")
	}
	venvBinHost := filepath.Join(root, venvBinRel)
	if err := os.MkdirAll(venvBinHost, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeTool := "mytool"
	if runtime.GOOS == "windows" {
		fakeTool = "mytool.exe"
	}
	if err := os.WriteFile(filepath.Join(venvBinHost, fakeTool), []byte("stub"), 0o755); err != nil {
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

	ag, err := New(Config{
		ListenAddr:          "127.0.0.1:0",
		AuthToken:           "obs-tok",
		Mapper:              mapper,
		Policy:              polEngine,
		LargeFileGuardBytes: 16 * 1024, // 16 KiB base; default .png stays 10 MiB!
		EnableWatcher:       false,
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := ag.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	// Verify assembleExecEnv prepends host venv bin dir and resolveArgvInVenv finds mytool.
	sess := ag.getOrCreateSession("s-venv", nil)
	envList, err := ag.assembleExecEnv(sess, map[string]string{"VIRTUAL_ENV": "/workspace/.venv"})
	if err != nil {
		t.Fatalf("assembleExecEnv: %v", err)
	}
	var gotPath string
	for _, kv := range envList {
		k, v, ok := strings.Cut(kv, "=")
		if ok && strings.EqualFold(k, "PATH") {
			gotPath = v
			break
		}
	}
	if !pathStartsWithDir(gotPath, venvBinHost) {
		t.Fatalf("expected PATH to start with %q, got %q", venvBinHost, gotPath)
	}
	resolved := resolveArgvInVenv(envList, []string{"mytool", "--version"}, root)
	if resolved[0] != filepath.Join(venvBinHost, fakeTool) {
		t.Fatalf("expected venv executable %q, got %q", filepath.Join(venvBinHost, fakeTool), resolved[0])
	}
	// Escaping HostRoot via VIRTUAL_ENV must be rejected and keep PIP_REQUIRE_VIRTUALENV=1.
	escapedEnv, err := ag.assembleExecEnv(sess, map[string]string{"VIRTUAL_ENV": "/workspace/../../outside-venv"})
	if err != nil {
		t.Fatalf("assembleExecEnv escape: %v", err)
	}
	sawPipRequire := false
	for _, kv := range escapedEnv {
		k, v, ok := strings.Cut(kv, "=")
		if ok && strings.EqualFold(k, "VIRTUAL_ENV") {
			t.Fatalf("expected escaping VIRTUAL_ENV to be dropped, got %s=%s", k, v)
		}
		if ok && k == "PIP_REQUIRE_VIRTUALENV" && v == "1" {
			sawPipRequire = true
		}
	}
	if !sawPipRequire {
		t.Fatalf("expected PIP_REQUIRE_VIRTUALENV=1 when VIRTUAL_ENV escapes HostRoot")
	}

	// Connect client over loopback to verify capabilities, per-extension EFBIG, and exec.logs.
	client := transport.NewClient(transport.ClientConfig{
		URL:       "ws://" + addr + protocol.TunnelPath,
		AuthToken: "obs-tok",
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer client.Close()

	var openResp protocol.SessionOpenResponse
	if err := client.Call(ctx, "s-obs", "", protocol.MethodSessionOpen, protocol.SessionOpenRequest{
		SessionID:      "s-obs",
		ClientVersion:  protocol.Version,
		WorkspaceMount: "/workspace",
	}, &openResp); err != nil {
		t.Fatalf("session.open: %v", err)
	}
	if openResp.Capabilities.LargeFileGuardExtBytes[".png"] != protocol.DefaultMediaLargeFileGuardBytes {
		t.Fatalf("expected .png guard in capabilities, got %+v", openResp.Capabilities.LargeFileGuardExtBytes)
	}

	// .log exceeds 16 KiB base guard -> EFBIG.
	var logResp protocol.ReadAllResponse
	err = client.Call(ctx, "s-obs", "", protocol.MethodFSReadAll, protocol.ReadAllRequest{Path: "/giant.log"}, &logResp)
	if rpcErr := protocol.AsRPCError(err); rpcErr == nil || rpcErr.Errno != protocol.ErrnoFBIG {
		t.Fatalf("expected EFBIG for giant.log, got %v", err)
	}

	// .png (48 KiB) allowed under 10 MiB extension override!
	var pngResp protocol.ReadAllResponse
	if err := client.Call(ctx, "s-obs", "", protocol.MethodFSReadAll, protocol.ReadAllRequest{Path: "/diagram.png"}, &pngResp); err != nil {
		t.Fatalf("expected diagram.png to succeed, got %v", err)
	}
	if len(pngResp.Data) != len(payload) {
		t.Fatalf("png len=%d want %d", len(pngResp.Data), len(payload))
	}

	// Start a command and verify exec.logs returns its buffered output.
	var startResp protocol.ExecStartResponse
	var req protocol.ExecStartRequest
	if runtime.GOOS == "windows" {
		req = protocol.ExecStartRequest{
			Command: `cmd /c echo LINE_ONE_OK`,
			Argv:    []string{"cmd", "/c", "echo", "LINE_ONE_OK"},
			Shell:   "none",
			Cwd:     "/workspace",
		}
	} else {
		req = protocol.ExecStartRequest{
			Command: `echo LINE_ONE_OK`,
			Argv:    []string{"echo", "LINE_ONE_OK"},
			Shell:   "none",
			Cwd:     "/workspace",
		}
	}
	if err := client.Call(ctx, "s-obs", "idem-logs-1", protocol.MethodExecStart, req, &startResp); err != nil {
		t.Fatalf("exec.start: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var st protocol.ExecStatusResponse
		if err := client.Call(ctx, "s-obs", "", protocol.MethodExecStatus, protocol.ExecStatusRequest{ExecID: startResp.ExecID}, &st); err == nil && !st.Running {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	var logsResp protocol.ExecLogsResponse
	if err := client.Call(ctx, "s-obs", "", protocol.MethodExecLogs, protocol.ExecLogsRequest{
		ExecID: startResp.ExecID,
		Stream: "stdout",
	}, &logsResp); err != nil {
		t.Fatalf("exec.logs: %v", err)
	}
	if !logsResp.Found || !strings.Contains(string(logsResp.Stdout), "LINE_ONE_OK") {
		t.Fatalf("unexpected exec.logs response: %+v stdout=%q", logsResp, string(logsResp.Stdout))
	}
}
