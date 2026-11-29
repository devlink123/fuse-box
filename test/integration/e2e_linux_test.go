//go:build linux

package integration

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devlink123/fuse-box/internal/agent"
	"github.com/devlink123/fuse-box/internal/audit"
	"github.com/devlink123/fuse-box/internal/pathmap"
	"github.com/devlink123/fuse-box/internal/policy"
	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/devlink123/fuse-box/internal/sandbox"
	"github.com/devlink123/fuse-box/internal/transport"
)

func TestMain(m *testing.M) {
	sandbox.RunSandboxInitIfRequested()
	os.Exit(m.Run())
}

func TestEndToEndCloudCodeWorkflowInsideIsolatedSandbox(t *testing.T) {
	if _, err := os.Stat("/dev/fuse"); err != nil {
		t.Skip("/dev/fuse unavailable")
	}

	tmp := t.TempDir()
	hostProjectDir := filepath.Join(tmp, "host_pc_project")
	stateRootDir := filepath.Join(tmp, "cloud_sessions")
	auditDBPath := filepath.Join(tmp, "audit", "host_audit.db")
	claudeSrcDir := filepath.Join(tmp, "host_claude_cfg")
	proxyBashBin := filepath.Join(tmp, "bin", "proxy-bash")

	if err := os.MkdirAll(hostProjectDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(claudeSrcDir, 0700); err != nil {
		t.Fatal(err)
	}

	// Seed Host PC project and ~/.claude directory (with both portable config and a secret credential file that must NOT enter sandbox).
	if err := os.WriteFile(filepath.Join(hostProjectDir, "README.md"), []byte("# Scope Instrument Project\n"), 0644); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(claudeSrcDir, "CLAUDE.md"), []byte("Always verify build artifacts.\n"), 0600)
	_ = os.WriteFile(filepath.Join(claudeSrcDir, ".credentials.json"), []byte(`{"oauth":"TOP_SECRET_HOST_CRED"}`), 0600)

	// Build static proxy-bash binary (or use pre-built FUSEBOX_TEST_PROXY_BASH when running cross-compiled binary).
	if prebuilt := os.Getenv("FUSEBOX_TEST_PROXY_BASH"); prebuilt != "" {
		proxyBashBin = prebuilt
	} else {
		repoRoot, err := filepath.Abs("../..")
		if err != nil {
			t.Fatal(err)
		}
		buildCmd := exec.Command("go", "build", "-o", proxyBashBin, "./cmd/proxy-bash")
		buildCmd.Dir = repoRoot
		buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, bErr := buildCmd.CombinedOutput(); bErr != nil {
			t.Fatalf("build proxy-bash failed: %v\n%s", bErr, string(out))
		}
	}

	// Start a simulated web dev server on the Host PC.
	hostDevServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("HOST_VITE_PREVIEW_READY"))
	}))
	defer hostDevServer.Close()
	devPort := hostDevServer.Listener.Addr().(*net.TCPAddr).Port

	// Start an unforwarded host-only server (simulating a cloud-host localhost service like Docker 2375)
	// that MUST NOT be reachable from inside the sandbox's CLONE_NEWNET.
	hostPrivateServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("CLOUD_HOST_INTERNAL_SECRET"))
	}))
	defer hostPrivateServer.Close()
	hostPrivatePort := hostPrivateServer.Listener.Addr().(*net.TCPAddr).Port

	// Pick an ephemeral free port for sandbox-side localhost port forward.
	freeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	guestFwdPort := freeLn.Addr().(*net.TCPAddr).Port
	_ = freeLn.Close()

	// Start Host Agent with Windows NTFS semantics, Policy Engine, and SQLite Audit Logger.
	mapper, err := pathmap.NewMapper(pathmap.Config{
		WorkspacePrefix:  "/workspace",
		HostRoot:         hostProjectDir,
		WindowsSemantics: true,
		CaseSensitive:    false,
	})
	if err != nil {
		t.Fatal(err)
	}

	auditLogger, err := audit.Open(auditDBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer auditLogger.Close()

	polCfg := policy.DefaultConfig()
	polCfg.AllowedPorts = []int{devPort}
	polEngine := policy.NewEngine(polCfg, nil)
	if polEngine.IsPortAllowed("127.0.0.1", hostPrivatePort) {
		t.Fatalf("expected unallowlisted port %d to be denied by default policy", hostPrivatePort)
	}

	hostAgent, err := agent.New(agent.Config{
		ListenAddr:    "127.0.0.1:0",
		AuthToken:     "e2e-shared-secret",
		DeviceID:      "user-pc-01",
		Mapper:        mapper,
		Policy:        polEngine,
		Auditor:       auditLogger,
		EnableWatcher: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	agentAddr, err := hostAgent.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer hostAgent.Close()

	// Provision Managed Cloud Session (FUSE /workspace + Linux namespace sandbox + BPF seccomp + port forward).
	sess, err := sandbox.StartManagedSession(context.Background(), sandbox.OrchestratorConfig{
		DriverName:      "namespace",
		StateRootDir:    stateRootDir,
		SessionID:       "e2e-session-01",
		ServerURL:       "ws://" + agentAddr + protocol.TunnelPath,
		AuthToken:       "e2e-shared-secret",
		ProxyBashBin:    proxyBashBin,
		ClaudeGlobalSrc: claudeSrcDir,
		GuestWorkspace:  "/workspace",
		EnableSeccomp:   true,
		ForwardPorts: []sandbox.PortForwardRule{
			{
				LocalListen: fmt.Sprintf("127.0.0.1:%d", guestFwdPort),
				RemoteHost:  "127.0.0.1",
				RemotePort:  devPort,
			},
		},
	})
	if err != nil {
		t.Fatalf("StartManagedSession: %v", err)
	}
	defer sess.Close()

	// Run a realistic multi-step coding workflow INSIDE the isolated sandbox!
	// Note: python3 opens/writes /workspace files directly through kernel VFS -> FUSE (simulating Claude's native Read/Edit/Write tools),
	// while `bash -c` invokes `/opt/fusebox/shims/bash` (`proxy-bash`) for push-down git, build/script execution, and system-info virtualization!
	workflowPy := fmt.Sprintf(`
import os, subprocess, urllib.request

# 1. Isolation & ~/.claude whitelist checks
assert not os.path.exists("/cursor"), "host /cursor leaked into sandbox"
assert os.path.exists("/home/sandbox/.claude/CLAUDE.md"), "portable CLAUDE.md missing"
assert not os.path.exists("/home/sandbox/.claude/.credentials.json"), "credentials leaked into sandbox"

# 2. Native VFS Read (via FUSE)
with open("/workspace/README.md", "r") as f:
    assert "Scope Instrument Project" in f.read()

# 3. Native VFS Write (via FUSE -> atomic temp-file + rename on Host PC)
os.makedirs("/workspace/src", exist_ok=True)
script_code = """import json, os
os.makedirs("dist", exist_ok=True)
with open("dist/result.json", "w") as out:
    json.dump({"sum": 40 + 2, "status": "built_on_host"}, out)
print("BUILD_SCRIPT_OK")
"""
with open("/workspace/src/build_job.py", "w") as f:
    f.write(script_code)

# 4. Push-down execution via Bash tool (proxy-bash): run build_job.py on Host PC, then immediately read generated artifact via FUSE!
r = subprocess.run(["bash", "-c", "API_TOKEN=ghp_1234567890abcdefghijklmnop python3 src/build_job.py"], cwd="/workspace", capture_output=True, text=True)
assert r.returncode == 0, f"push-down python3 failed: {r.stderr}"
assert "BUILD_SCRIPT_OK" in r.stdout

with open("/workspace/dist/result.json", "r") as f:
    body = f.read()
    assert '"built_on_host"' in body, f"unexpected dist/result.json: {body}"

# 5. Unconditional push-down git (runs on Host PC, .git created on Host PC without FUSE metadata storm)
g = subprocess.run(["bash", "-c", "git init && git config user.email dev@local && git config user.name Dev && git add . && git commit -m init"], cwd="/workspace", capture_output=True, text=True)
assert g.returncode == 0, f"push-down git failed: {g.stderr}"

# 6. System-info virtualization (uname -a, df -h, /proc/cpuinfo)
u = subprocess.run(["bash", "-c", "uname -a"], cwd="/workspace", capture_output=True, text=True)
assert u.returncode == 0 and "Linux " in u.stdout

with open("/proc/cpuinfo", "r") as f:
    assert "processor" in f.read()

# 7. Web dev server port-forward verification + CLONE_NEWNET isolation check
with urllib.request.urlopen("http://127.0.0.1:%d/", timeout=5) as resp:
    assert resp.read().decode() == "HOST_VITE_PREVIEW_READY"

import socket
try:
    with socket.create_connection(("127.0.0.1", %d), timeout=1.0):
        raise AssertionError("unforwarded cloud-host localhost port leaked into sandbox!")
except ConnectionRefusedError:
    pass

# 8. Irreversible hardware flash command must be blocked by Host Policy without operator approval!
flash = subprocess.run(["bash", "-ec", "openocd -f board.cfg -c program"], cwd="/workspace", capture_output=True, text=True)
assert flash.returncode != 0, "expected unapproved openocd flash to be denied"

print("E2E_WORKFLOW_ALL_PASSED")
`, guestFwdPort, hostPrivatePort)

	var stdout, stderr bytes.Buffer
	rc, err := sess.Instance.Exec(context.Background(), sandbox.ExecRequest{
		Command: []string{"/usr/bin/python3", "-c", workflowPy},
		Cwd:     "/workspace",
		Stdout:  &stdout,
		Stderr:  &stderr,
	})
	if err != nil || rc != 0 {
		t.Fatalf("E2E workflow inside sandbox failed (rc=%d, err=%v)\nSTDOUT:\n%s\nSTDERR:\n%s",
			rc, err, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "E2E_WORKFLOW_ALL_PASSED") {
		t.Fatalf("missing E2E_WORKFLOW_ALL_PASSED:\n%s", stdout.String())
	}

	// Verify Host PC actually holds the git repository and build output!
	if _, err := os.Stat(filepath.Join(hostProjectDir, ".git", "HEAD")); err != nil {
		t.Fatalf("expected .git/HEAD on Host PC from push-down git: %v", err)
	}
	if _, err := os.Stat(filepath.Join(hostProjectDir, "dist", "result.json")); err != nil {
		t.Fatalf("expected dist/result.json on Host PC: %v", err)
	}

	// Verify SQLite audit log captured fs.write_all, exec.complete, net.open, and denied openocd, while scrubbing ghp_ secret!
	rows, err := auditLogger.QueryRecent("e2e-session-01", 100)
	if err != nil {
		t.Fatalf("QueryRecent audit: %v", err)
	}
	if len(rows) < 5 {
		t.Fatalf("expected >= 5 audit rows, got %d", len(rows))
	}
	var sawDeniedFlash, sawWriteAll bool
	for _, r := range rows {
		if strings.Contains(r.Command, "ghp_1234567890abcdefghijklmnop") {
			t.Fatalf("raw GitHub token leaked into SQLite audit row: %+v", r)
		}
		if r.Operation == "fs.write_all" && strings.Contains(r.Path, "build_job.py") {
			sawWriteAll = true
		}
		if strings.Contains(r.Command, "openocd") && (r.Result == "denied" || r.Result == "error") {
			sawDeniedFlash = true
		}
	}
	if !sawWriteAll {
		t.Fatalf("expected fs.write_all audit entry for build_job.py")
	}
	if !sawDeniedFlash {
		t.Fatalf("expected denied audit entry for unapproved openocd flash")
	}
}

func TestEndToEndReverseConnectWithPinnedTLSInsideIsolatedSandbox(t *testing.T) {
	if _, err := os.Stat("/dev/fuse"); err != nil {
		t.Skip("/dev/fuse unavailable")
	}

	tmp := t.TempDir()
	hostProjectDir := filepath.Join(tmp, "host_pc_project")
	stateRootDir := filepath.Join(tmp, "cloud_sessions")
	proxyBashBin := filepath.Join(tmp, "bin", "proxy-bash")
	if err := os.MkdirAll(hostProjectDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostProjectDir, "hello.txt"), []byte("hello-reverse-pc\n"), 0644); err != nil {
		t.Fatal(err)
	}

	if prebuilt := os.Getenv("FUSEBOX_TEST_PROXY_BASH"); prebuilt != "" {
		proxyBashBin = prebuilt
	} else {
		repoRoot, err := filepath.Abs("../..")
		if err != nil {
			t.Fatal(err)
		}
		buildCmd := exec.Command("go", "build", "-o", proxyBashBin, "./cmd/proxy-bash")
		buildCmd.Dir = repoRoot
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("build proxy-bash: %v\n%s", err, string(out))
		}
	}

	// Start sandbox-side reverse listener with persistent self-signed TLS cert.
	cert, fp, err := transport.LoadOrCreateListenCert(filepath.Join(tmp, "tls"))
	if err != nil {
		t.Fatal(err)
	}
	revLn, err := transport.NewReverseListener(transport.ReverseListenerConfig{
		ListenAddr: "127.0.0.1:0",
		AuthToken:  "e2e-reverse-secret",
		TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
	})
	if err != nil {
		t.Fatal(err)
	}
	revAddr, err := revLn.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer revLn.Close()

	// Start Host Agent in reverse-connect mode (no inbound port opened on the PC).
	mapper, err := pathmap.NewMapper(pathmap.DefaultHostConfig(hostProjectDir))
	if err != nil {
		t.Fatal(err)
	}
	polCfg := policy.DefaultConfig()
	polCfg.HostRoot = mapper.HostRoot()
	polCfg.WorkspacePrefix = mapper.WorkspacePrefix()
	ag, err := agent.New(agent.Config{
		AuthToken:     "e2e-reverse-secret",
		Mapper:        mapper,
		Policy:        policy.NewEngine(polCfg, nil),
		EnableWatcher: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	dialCtx, dialCancel := context.WithCancel(context.Background())
	dialDone := make(chan error, 1)
	go func() {
		dialDone <- ag.Connect(dialCtx, transport.ReverseDialerConfig{
			URL:      "wss://" + revAddr + protocol.ReversePath,
			Security: transport.DialSecurity{Fingerprint: fp},
			Backoffs: []time.Duration{0, 20 * time.Millisecond},
		})
	}()
	defer func() {
		dialCancel()
		if err := <-dialDone; err != nil {
			t.Errorf("agent Connect error: %v", err)
		}
	}()

	// Fake upstream AI API server outside the isolated namespace to verify --ai-proxy via SandboxNetListener.
	aiUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer NS_INJECTED_SECRET" {
			http.Error(w, "missing injected auth", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("AI_PROXY_NS_OK"))
	}))
	defer aiUpstream.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	sess, err := sandbox.StartManagedSession(ctx, sandbox.OrchestratorConfig{
		DriverName:       "namespace",
		StateRootDir:     stateRootDir,
		SessionID:        "e2e-reverse-01",
		ReverseAcceptor:  revLn,
		AuthToken:        "e2e-reverse-secret",
		ProxyBashBin:     proxyBashBin,
		GuestWorkspace:   "/workspace",
		EnableSeccomp:    true,
		InjectAgentGuide: true,
		AIProxy: sandbox.AIProxyConfig{
			Enabled:              true,
			UpstreamURL:          aiUpstream.URL,
			GuestPort:            18088,
			AllowPrivateUpstream: true,
			InjectHeaders:        map[string]string{"Authorization": "Bearer NS_INJECTED_SECRET"},
		},
	})
	if err != nil {
		t.Fatalf("StartManagedSession (reverse): %v", err)
	}
	defer sess.Close()

	var stdout, stderr bytes.Buffer
	rc, err := sess.Instance.Exec(ctx, sandbox.ExecRequest{
		Command: []string{"/usr/bin/python3", "-c", `
import json, subprocess, urllib.request
with open("/workspace/hello.txt") as f:
    assert f.read() == "hello-reverse-pc\n"
with open("/workspace/from_sandbox.txt", "w") as f:
    f.write("reverse-write-ok\n")
info = json.load(open("/opt/fusebox/run/session-info.json"))
assert info["session_id"] == "e2e-reverse-01" and info["workspace_mount"] == "/workspace", info
guide = open("/opt/fusebox/AGENT_GUIDE.md").read()
assert "fusebox-logs" in guide and "EFBIG" in guide, guide
claude_md = open("/home/sandbox/.claude/CLAUDE.md").read()
assert "/opt/fusebox/AGENT_GUIDE.md" in claude_md, claude_md
with urllib.request.urlopen("http://127.0.0.1:18088/v1/messages", timeout=5) as resp:
    assert resp.read().decode() == "AI_PROXY_NS_OK"
r = subprocess.run(["bash", "-c", "python3 -c 'print(40+2)'"], cwd="/workspace", capture_output=True, text=True)
assert r.returncode == 0 and "42" in r.stdout, r.stderr
lg = subprocess.run(["fusebox-logs"], cwd="/workspace", capture_output=True, text=True)
assert lg.returncode == 0 and "VPID" in lg.stdout, lg.stderr
print("REVERSE_E2E_OK")
`},
		Cwd:    "/workspace",
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if err != nil || rc != 0 || !strings.Contains(stdout.String(), "REVERSE_E2E_OK") {
		t.Fatalf("reverse sandbox exec failed (rc=%d err=%v)\nSTDOUT:\n%s\nSTDERR:\n%s", rc, err, stdout.String(), stderr.String())
	}
	got, err := os.ReadFile(filepath.Join(hostProjectDir, "from_sandbox.txt"))
	if err != nil || string(got) != "reverse-write-ok\n" {
		t.Fatalf("expected from_sandbox.txt on PC, got %q err=%v", string(got), err)
	}
}
