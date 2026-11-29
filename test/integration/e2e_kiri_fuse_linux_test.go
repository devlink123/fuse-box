//go:build linux

package integration

import (
	"bytes"
	"context"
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
)

func kiriRuntimeAvailable() (string, error) {
	if _, err := exec.LookPath("kiri"); err != nil {
		return "", fmt.Errorf("kiri not on PATH: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "kiri", "info")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("kiri info failed: %w (%s)", err, string(out))
	}
	if !strings.Contains(string(out), "Server Version") && !strings.Contains(string(out), "Kiri") && !strings.Contains(string(out), "kiri") {
		// Still treat a zero exit as available; engine is up.
	}
	return string(out), nil
}

func requireKiriAndFUSE(t *testing.T) {
	t.Helper()
	if _, err := os.Stat("/dev/fuse"); err != nil {
		t.Skip("/dev/fuse unavailable")
	}
	if _, err := kiriRuntimeAvailable(); err != nil {
		t.Skipf("kiri runtime not usable: %v", err)
	}
}

func buildProxyBash(t *testing.T, dest string) {
	t.Helper()
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-o", dest, "./cmd/proxy-bash")
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, bErr := cmd.CombinedOutput(); bErr != nil {
		t.Fatalf("build proxy-bash failed: %v\n%s", bErr, string(out))
	}
}

func execIn(t *testing.T, inst sandbox.Instance, timeout time.Duration, cmd ...string) (stdout, stderr string, rc int) {
	t.Helper()
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var outBuf, errBuf bytes.Buffer
	rc, err := inst.Exec(ctx, sandbox.ExecRequest{
		Command: cmd,
		Cwd:     "/workspace",
		Stdout:  &outBuf,
		Stderr:  &errBuf,
	})
	stdout, stderr = outBuf.String(), errBuf.String()
	if err != nil && rc == 0 {
		t.Fatalf("exec %v: err=%v rc=%d\nSTDOUT:\n%s\nSTDERR:\n%s", cmd, err, rc, stdout, stderr)
	}
	return stdout, stderr, rc
}

func mustExec(t *testing.T, inst sandbox.Instance, cmd ...string) string {
	t.Helper()
	stdout, stderr, rc := execIn(t, inst, 20*time.Second, cmd...)
	if rc != 0 {
		t.Fatalf("exec %v failed rc=%d\nSTDOUT:\n%s\nSTDERR:\n%s", cmd, rc, stdout, stderr)
	}
	return stdout
}

// TestLiveFUSEKiriWorkspaceAndShims is the FUSE + Kiri substrate suite.
// cargo/rustc are only checked as host push-down vs unshelled PATH spawn; they are
// not compiled inside the sandbox.
func TestLiveFUSEKiriWorkspaceAndShims(t *testing.T) {
	requireKiriAndFUSE(t)

	tmp := t.TempDir()
	hostProjectDir := filepath.Join(tmp, "host_project")
	stateRootDir := filepath.Join(tmp, "sessions")
	auditDBPath := filepath.Join(tmp, "audit", "host_audit.db")
	claudeSrcDir := filepath.Join(tmp, "host_claude_cfg")
	proxyBashBin := filepath.Join(tmp, "bin", "proxy-bash")

	if err := os.MkdirAll(hostProjectDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(claudeSrcDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostProjectDir, "README.md"), []byte("# kiri fuse substrate\nhello-from-host\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostProjectDir, "notes.txt"), []byte("alpha beta gamma\n"), 0644); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(claudeSrcDir, "CLAUDE.md"), []byte("portable-claude-rules\n"), 0600)
	_ = os.WriteFile(filepath.Join(claudeSrcDir, "settings.json"), []byte(`{"theme":"dark"}`), 0600)
	_ = os.WriteFile(filepath.Join(claudeSrcDir, ".credentials.json"), []byte(`{"oauth":"TOP_SECRET_HOST_CRED"}`), 0600)

	buildProxyBash(t, proxyBashBin)

	hostDevServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("HOST_DEV_OK"))
	}))
	defer hostDevServer.Close()
	devPort := hostDevServer.Listener.Addr().(*net.TCPAddr).Port

	freeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	guestFwdPort := freeLn.Addr().(*net.TCPAddr).Port
	_ = freeLn.Close()

	mapper, err := pathmap.NewMapper(pathmap.Config{
		WorkspacePrefix: "/workspace",
		HostRoot:        hostProjectDir,
		CaseSensitive:   true,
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

	hostAgent, err := agent.New(agent.Config{
		ListenAddr:    "127.0.0.1:0",
		AuthToken:     "kiri-e2e-secret",
		DeviceID:      "kiri-e2e-host",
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

	sess, err := sandbox.StartManagedSession(context.Background(), sandbox.OrchestratorConfig{
		DriverName:      "kiri",
		StateRootDir:    stateRootDir,
		SessionID:       "kiri-e2e-01",
		ServerURL:       "ws://" + agentAddr + protocol.TunnelPath,
		AuthToken:       "kiri-e2e-secret",
		ProxyBashBin:    proxyBashBin,
		ClaudeGlobalSrc: claudeSrcDir,
		GuestWorkspace:  "/workspace",
		EnableSeccomp:   true,
		OCIImage:        "debian:bookworm-slim",
		ExtraEnv: map[string]string{
			"FUSEBOX_AGENT_HOOK": "ready",
		},
		ForwardPorts: []sandbox.PortForwardRule{{
			LocalListen: fmt.Sprintf("127.0.0.1:%d", guestFwdPort),
			RemoteHost:  "127.0.0.1",
			RemotePort:  devPort,
		}},
	})
	if err != nil {
		t.Fatalf("StartManagedSession(kiri): %v", err)
	}
	defer sess.Close()

	if sess.Instance.DriverName() != "oci" {
		t.Fatalf("expected oci instance, got %s", sess.Instance.DriverName())
	}

	t.Run("fuse_read_direct_cat", func(t *testing.T) {
		out := mustExec(t, sess.Instance, "/bin/cat", "/workspace/README.md")
		if !strings.Contains(out, "hello-from-host") {
			t.Fatalf("FUSE read missed host content: %q", out)
		}
	})

	t.Run("fuse_write_direct_shell", func(t *testing.T) {
		mustExec(t, sess.Instance, "/bin/sh", "-c", "printf 'written-via-fuse\n' > /workspace/src-out.txt")
		hostBody, err := os.ReadFile(filepath.Join(hostProjectDir, "src-out.txt"))
		if err != nil {
			t.Fatalf("host did not see FUSE write: %v", err)
		}
		if !strings.Contains(string(hostBody), "written-via-fuse") {
			t.Fatalf("unexpected host file: %q", hostBody)
		}
	})

	t.Run("fuse_edit_overwrite", func(t *testing.T) {
		mustExec(t, sess.Instance, "/bin/sh", "-c", "printf 'edited-notes\n' > /workspace/notes.txt")
		hostBody, err := os.ReadFile(filepath.Join(hostProjectDir, "notes.txt"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(string(hostBody)) != "edited-notes" {
			t.Fatalf("overwrite did not land on host: %q", hostBody)
		}
	})

	t.Run("fuse_mkdir_nested", func(t *testing.T) {
		mustExec(t, sess.Instance, "/bin/mkdir", "-p", "/workspace/pkg/util")
		mustExec(t, sess.Instance, "/bin/sh", "-c", "printf 'nested\n' > /workspace/pkg/util/x.txt")
		if _, err := os.Stat(filepath.Join(hostProjectDir, "pkg", "util", "x.txt")); err != nil {
			t.Fatalf("nested mkdir/write missing on host: %v", err)
		}
	})

	t.Run("fuse_glob_ls", func(t *testing.T) {
		out := mustExec(t, sess.Instance, "/bin/ls", "-1", "/workspace")
		if !strings.Contains(out, "README.md") || !strings.Contains(out, "notes.txt") {
			t.Fatalf("ls /workspace incomplete: %q", out)
		}
	})

	t.Run("fuse_grep_direct", func(t *testing.T) {
		out := mustExec(t, sess.Instance, "/bin/grep", "-n", "hello-from-host", "/workspace/README.md")
		if !strings.Contains(out, "hello-from-host") {
			t.Fatalf("direct grep missed content: %q", out)
		}
	})

	t.Run("extra_env_hook", func(t *testing.T) {
		out := mustExec(t, sess.Instance, "/usr/bin/printenv", "FUSEBOX_AGENT_HOOK")
		if strings.TrimSpace(out) != "ready" {
			t.Fatalf("ExtraEnv not visible in container: %q", out)
		}
	})

	t.Run("home_isolation_and_claude_whitelist", func(t *testing.T) {
		out := mustExec(t, sess.Instance, "/usr/bin/printenv", "HOME")
		home := strings.TrimSpace(out)
		if home == "/home/box" {
			t.Fatalf("container HOME leaked to host /home/box")
		}
		if home != "/home/sandbox" {
			t.Fatalf("expected HOME=/home/sandbox (agent config hook), got %q", home)
		}
		stdout, stderr, rc := execIn(t, sess.Instance, 10*time.Second, "/bin/cat", "/home/sandbox/.claude/CLAUDE.md")
		if rc != 0 || !strings.Contains(stdout, "portable-claude-rules") {
			t.Fatalf("whitelisted CLAUDE.md missing in container home rc=%d out=%q err=%q", rc, stdout, stderr)
		}
		_, _, credRC := execIn(t, sess.Instance, 10*time.Second, "/bin/sh", "-c", "test -e /home/sandbox/.claude/.credentials.json")
		if credRC == 0 {
			t.Fatalf("credentials file leaked into container ~/.claude")
		}
	})

	t.Run("bash_c_proxy_or_shell", func(t *testing.T) {
		out := mustExec(t, sess.Instance, "bash", "-c", "echo bash-c-ok; command -v bash")
		if !strings.Contains(out, "bash-c-ok") {
			t.Fatalf("bash -c failed: %q", out)
		}
		// shim bash should be ahead of PATH
		if !strings.Contains(out, "/opt/fusebox/shims/bash") {
			t.Logf("bash was not the proxy shim (PATH may have bypassed shims): %q", out)
		}
	})

	t.Run("git_pushdown_via_bash_c", func(t *testing.T) {
		out, stderr, rc := execIn(t, sess.Instance, 30*time.Second, "bash", "-c", "git init && git config user.email dev@local && git config user.name Dev && git add README.md && git commit -m init")
		if rc != 0 {
			t.Fatalf("bash -c git push-down failed rc=%d\nSTDOUT:\n%s\nSTDERR:\n%s", rc, out, stderr)
		}
		if _, err := os.Stat(filepath.Join(hostProjectDir, ".git", "HEAD")); err != nil {
			t.Fatalf("expected .git on host from push-down: %v", err)
		}
	})

	t.Run("direct_rg_shim_vs_absolute", func(t *testing.T) {
		out, stderr, rc := execIn(t, sess.Instance, 20*time.Second, "rg", "-n", "hello-from-host", "/workspace/README.md")
		if rc != 0 || !strings.Contains(out, "hello-from-host") {
			t.Fatalf("PATH rg (shim) failed rc=%d out=%q err=%q", rc, out, stderr)
		}
	})

	t.Run("direct_cargo_no_shim_vs_bash_c_pushdown", func(t *testing.T) {
		// Known gap: cargo is in alwaysPushDownTools but not DefaultShimNames.
		// Direct PATH spawn should NOT hit the shim. bash -c cargo should.
		directOut, directErr, directRC := execIn(t, sess.Instance, 15*time.Second, "sh", "-c", "command -v cargo || true; cargo --version")
		// Use env -i? Better: exec cargo with no shell — Instance.Exec of ["cargo","--version"]
		d2, d2err, d2rc := execIn(t, sess.Instance, 15*time.Second, "cargo", "--version")
		bashOut, bashErr, bashRC := execIn(t, sess.Instance, 15*time.Second, "bash", "-c", "cargo --version")

		t.Logf("command -v cargo (via sh): rc=%d out=%q err=%q", directRC, directOut, directErr)
		t.Logf("direct cargo --version: rc=%d out=%q err=%q", d2rc, d2, d2err)
		t.Logf("bash -c cargo --version: rc=%d out=%q err=%q", bashRC, bashOut, bashErr)

		if d2rc == 0 && bashRC != 0 {
			t.Fatalf("direct cargo succeeded but bash -c cargo failed; unexpected for push-down design")
		}
		// If host has cargo, bash -c should succeed via push-down even if cargo is absent in the image.
		if _, err := exec.LookPath("cargo"); err == nil && bashRC != 0 {
			t.Fatalf("host cargo exists but bash -c cargo failed (push-down broken): out=%q err=%q", bashOut, bashErr)
		}
	})

	t.Run("mcp_style_direct_spawn", func(t *testing.T) {
		// MCP is spawned internally, not via the Bash tool: exec a binary with an absolute path.
		out := mustExec(t, sess.Instance, "/bin/echo", "mcp-direct-ok")
		if !strings.Contains(out, "mcp-direct-ok") {
			t.Fatalf("direct exec failed: %q", out)
		}
	})

	t.Run("port_forward_and_outbound_tcp", func(t *testing.T) {
		script := fmt.Sprintf("bash -c 'exec 3<>/dev/tcp/127.0.0.1/%d && printf \"GET / HTTP/1.0\\r\\nHost: 127.0.0.1\\r\\n\\r\\n\" >&3 && cat <&3'", guestFwdPort)
		out, stderr, rc := execIn(t, sess.Instance, 15*time.Second, "/bin/sh", "-c", script)
		if rc != 0 || !strings.Contains(out, "HOST_DEV_OK") {
			t.Fatalf("port-forward via /dev/tcp failed rc=%d out=%q err=%q", rc, out, stderr)
		}
	})
}
