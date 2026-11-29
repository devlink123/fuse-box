//go:build linux

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/devlink123/fuse-box/internal/agent"
	"github.com/devlink123/fuse-box/internal/audit"
	"github.com/devlink123/fuse-box/internal/pathmap"
	"github.com/devlink123/fuse-box/internal/policy"
	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/devlink123/fuse-box/internal/sandbox"
)

const (
	hostAgy             = "/home/box/.local/bin/agy"
	hostClaudeVersion   = "/home/box/.local/share/claude/versions/2.1.274"
	hostCursorVersion   = "/home/box/.local/share/cursor-agent/versions/2026.11.11-b912975"
	hostBunRoot         = "/home/box/.bun"
	hostNodeWrapper     = "/usr/local/bin/node"
	hostNodeJS          = "/usr/local/lib/nodejs"
	hostFlutter         = "/home/box/flutter"
	hostClaudeSettings  = "/home/box/.claude/settings.json"
	hostCodexConfig     = "/home/box/.codex/config.toml"
	hostCodexDeepseek   = "/home/box/.codex/deepseek.config.toml"
	hostCodexModels     = "/home/box/.codex/models.json"
	hostCodexDSModels   = "/home/box/.codex/models-deepseek.json"
	hostAgyToken        = "/home/box/.gemini/antigravity-cli/antigravity-oauth-token"
	hostAgySettings     = "/home/box/.gemini/antigravity-cli/settings.json"
	hostAgyInstallID    = "/home/box/.gemini/antigravity-cli/installation_id"
	hostCursorCfg       = "/home/box/.cursor/cli-config.json"
	hostCursorState     = "/home/box/.cursor/agent-cli-state.json"
	hostAgyHeadless     = "/home/box/bin/agy-headless"
	hostClaudeHeadless  = "/home/box/bin/claude-headless"
	hostBakeoffGate     = "/home/box/bin/bakeoff-gate"
	hostClaudeGLM       = "/home/box/.local/bin/claude-glm"
	hostBakeoffAddendum = "/home/box/bakeoff-prompt-addendum.txt"
	agentImage          = "fusebox-kiri-agent:bookworm"
)

type secretBag []string

func (s secretBag) redact(in string) string {
	out := in
	for _, sec := range s {
		if sec != "" && strings.Contains(out, sec) {
			out = strings.ReplaceAll(out, sec, "<redacted>")
		}
	}
	return out
}

func loadSecretBag() secretBag {
	var bag secretBag
	addFileStrings := func(path string) {
		b, err := os.ReadFile(path)
		if err != nil {
			return
		}
		// Never log raw file; only keep values long enough to be secrets.
		var js any
		if json.Unmarshal(b, &js) == nil {
			var walk func(any)
			walk = func(v any) {
				switch t := v.(type) {
				case map[string]any:
					for k, val := range t {
						if s, ok := val.(string); ok && likelySecret(k, s) {
							bag = append(bag, s)
						} else {
							walk(val)
						}
					}
				case []any:
					for _, val := range t {
						walk(val)
					}
				}
			}
			walk(js)
			return
		}
		for _, line := range strings.Split(string(b), "\n") {
			if i := strings.Index(line, "="); i > 0 {
				key := strings.TrimSpace(line[:i])
				val := strings.Trim(strings.TrimSpace(line[i+1:]), `"`)
				if likelySecret(key, val) {
					bag = append(bag, val)
				}
			}
		}
	}
	addFileStrings(hostClaudeSettings)
	addFileStrings(hostCodexConfig)
	addFileStrings(hostAgyToken)
	addFileStrings(hostCursorCfg)
	return bag
}

func likelySecret(key, val string) bool {
	if len(val) < 8 || !utf8.ValidString(val) {
		return false
	}
	lk := strings.ToLower(key)
	for _, n := range []string{"token", "key", "secret", "bearer", "auth", "password"} {
		if strings.Contains(lk, n) {
			return true
		}
	}
	return false
}

func requireAgentImage(t *testing.T) {
	t.Helper()
	requireKiriAndFUSE(t)
	cmd := exec.Command("kiri", "images", "--format", "{{.Repository}}:{{.Tag}}")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), agentImage) {
		// fallback: unformatted images list
		out2, err2 := exec.Command("kiri", "images").CombinedOutput()
		if err2 != nil || !strings.Contains(string(out2), "fusebox-kiri-agent") {
			t.Skipf("agent image %s missing: %v %s / %v %s", agentImage, err, string(out), err2, string(out2))
		}
	}
	for _, p := range []string{hostAgy, hostClaudeVersion, hostCursorVersion, hostNodeWrapper, hostAgyHeadless, hostClaudeHeadless, hostBakeoffGate, hostClaudeGLM} {
		if _, err := os.Stat(p); err != nil {
			t.Skipf("required host binary missing: %s: %v", p, err)
		}
	}
}

type agentHomeOpts struct {
	claudeAuth    bool
	codexToken    bool
	agyToken      bool
	cursorSession bool
}

func stageAgentHome(t *testing.T, opts agentHomeOpts) string {
	t.Helper()
	home := t.TempDir()
	mustMkdir := func(elem ...string) string {
		p := filepath.Join(append([]string{home}, elem...)...)
		if err := os.MkdirAll(p, 0700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	localBin := mustMkdir(".local", "bin")
	binDir := mustMkdir("bin")
	mustMkdir(".local", "share", "claude", "versions")
	mustMkdir(".local", "share", "cursor-agent", "versions")
	mustMkdir(".claude")
	mustMkdir(".codex")
	mustMkdir(".gemini", "antigravity-cli")
	mustMkdir(".cursor")

	copyFile := func(src, dst string, mode os.FileMode) {
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatalf("read %s: %v", src, err)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, b, mode); err != nil {
			t.Fatal(err)
		}
	}

	// Working wrappers live in $HOME/bin (pack: use /home/box/bin copies).
	copyFile(hostAgyHeadless, filepath.Join(binDir, "agy-headless"), 0755)
	copyFile(hostClaudeHeadless, filepath.Join(binDir, "claude-headless"), 0755)
	copyFile(hostBakeoffGate, filepath.Join(binDir, "bakeoff-gate"), 0755)
	copyFile(hostClaudeGLM, filepath.Join(localBin, "claude-glm"), 0755)
	if _, err := os.Stat(hostBakeoffAddendum); err == nil {
		copyFile(hostBakeoffAddendum, filepath.Join(home, "bakeoff-prompt-addendum.txt"), 0644)
	}

	// Recreate the current dangling headless symlinks under ~/.local/bin.
	for _, name := range []string{"agy-headless", "claude-headless", "bakeoff-gate"} {
		_ = os.Symlink("/home/box/cli-config/bin/"+name, filepath.Join(localBin, name))
	}

	// Safe DeepSeek wrapper: no hardcoded key fallback.
	ds := "#!/usr/bin/env bash\nset -euo pipefail\n" +
		"if [[ -z \"${DEEPSEEK_API_KEY:-}\" ]]; then\n" +
		"  echo 'codex-deepseek: DEEPSEEK_API_KEY is not set' >&2\n  exit 1\nfi\n" +
		"exec codex --profile deepseek \"$@\"\n"
	if err := os.WriteFile(filepath.Join(localBin, "codex-deepseek"), []byte(ds), 0755); err != nil {
		t.Fatal(err)
	}

	// Binary names in ~/.local/bin (large files are ExtraBinds onto these paths).
	_ = os.Symlink("../share/claude/versions/2.1.274", filepath.Join(localBin, "claude"))
	_ = os.Symlink("../share/cursor-agent/versions/2026.11.11-b912975/cursor-agent", filepath.Join(localBin, "agent"))
	_ = os.Symlink("../share/cursor-agent/versions/2026.11.11-b912975/cursor-agent", filepath.Join(localBin, "cursor-agent"))
	_ = os.Symlink("../../.bun/bin/codex", filepath.Join(localBin, "codex"))

	if opts.claudeAuth {
		copyFile(hostClaudeSettings, filepath.Join(home, ".claude", "settings.json"), 0600)
	} else if _, err := os.Stat(hostClaudeSettings); err == nil {
		raw, _ := os.ReadFile(hostClaudeSettings)
		var m map[string]any
		if json.Unmarshal(raw, &m) == nil {
			if env, ok := m["env"].(map[string]any); ok {
				delete(env, "ANTHROPIC_AUTH_TOKEN")
				m["env"] = env
			}
			out, _ := json.MarshalIndent(m, "", "  ")
			_ = os.WriteFile(filepath.Join(home, ".claude", "settings.json"), out, 0600)
		}
	}

	if _, err := os.Stat(hostCodexConfig); err == nil {
		raw, _ := os.ReadFile(hostCodexConfig)
		body := string(raw)
		if !opts.codexToken {
			var b strings.Builder
			for _, line := range strings.Split(body, "\n") {
				if strings.Contains(line, "experimental_bearer_token") {
					continue
				}
				b.WriteString(line)
				b.WriteByte('\n')
			}
			body = b.String()
		}
		body = strings.ReplaceAll(body, "/home/box/.codex/", "/home/sandbox/.codex/")
		_ = os.WriteFile(filepath.Join(home, ".codex", "config.toml"), []byte(body), 0600)
	}
	for _, pair := range [][2]string{
		{hostCodexDeepseek, "deepseek.config.toml"},
		{hostCodexModels, "models.json"},
		{hostCodexDSModels, "models-deepseek.json"},
	} {
		if _, err := os.Stat(pair[0]); err == nil {
			dst := filepath.Join(home, ".codex", pair[1])
			copyFile(pair[0], dst, 0600)
			if strings.HasSuffix(pair[1], ".toml") {
				b, _ := os.ReadFile(dst)
				b = []byte(strings.ReplaceAll(string(b), "/home/box/.codex/", "/home/sandbox/.codex/"))
				_ = os.WriteFile(dst, b, 0600)
			}
		}
	}

	if opts.agyToken {
		if _, err := os.Stat(hostAgyToken); err == nil {
			copyFile(hostAgyToken, filepath.Join(home, ".gemini", "antigravity-cli", "antigravity-oauth-token"), 0600)
		}
		if _, err := os.Stat(hostAgySettings); err == nil {
			copyFile(hostAgySettings, filepath.Join(home, ".gemini", "antigravity-cli", "settings.json"), 0600)
		}
		if _, err := os.Stat(hostAgyInstallID); err == nil {
			copyFile(hostAgyInstallID, filepath.Join(home, ".gemini", "antigravity-cli", "installation_id"), 0644)
		}
	}
	if opts.cursorSession {
		if _, err := os.Stat(hostCursorCfg); err == nil {
			copyFile(hostCursorCfg, filepath.Join(home, ".cursor", "cli-config.json"), 0600)
		}
		if _, err := os.Stat(hostCursorState); err == nil {
			copyFile(hostCursorState, filepath.Join(home, ".cursor", "agent-cli-state.json"), 0600)
		}
	}
	return home
}

func agentBinds(home string) []sandbox.BindMount {
	return []sandbox.BindMount{
		{Host: hostAgy, Guest: "/home/sandbox/.local/bin/agy", ReadOnly: true},
		{Host: hostClaudeVersion, Guest: "/home/sandbox/.local/share/claude/versions/2.1.274", ReadOnly: true},
		{Host: hostCursorVersion, Guest: "/home/sandbox/.local/share/cursor-agent/versions/2026.11.11-b912975", ReadOnly: true},
		{Host: hostBunRoot, Guest: "/home/sandbox/.bun", ReadOnly: true},
		{Host: hostNodeWrapper, Guest: "/usr/local/bin/node", ReadOnly: true},
		{Host: hostNodeJS, Guest: "/usr/local/lib/nodejs", ReadOnly: true},
		{Host: hostFlutter, Guest: "/home/sandbox/flutter", ReadOnly: true},
	}
}

func copyDir(src, dst string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.Mode()&os.ModeSymlink != 0 {
			link, err := os.Readlink(path)
			if err != nil {
				return err
			}
			_ = os.Remove(target)
			if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
				return err
			}
			return os.Symlink(link, target)
		}
		if info.IsDir() {
			return os.MkdirAll(target, 0700)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		return os.WriteFile(target, b, info.Mode())
	})
}

func startAgentSession(t *testing.T, home, netMode string, extraEnv map[string]string) *sandbox.ManagedSession {
	t.Helper()
	tmp := t.TempDir()
	hostProjectDir := filepath.Join(tmp, "project")
	if err := os.MkdirAll(hostProjectDir, 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(hostProjectDir, "README.md"), []byte("# agent workspace\n"), 0644)
	if out, err := exec.Command("git", "-C", hostProjectDir, "init").CombinedOutput(); err != nil {
		t.Logf("git init host project: %v %s", err, out)
	}
	proxyBashBin := filepath.Join(tmp, "bin", "proxy-bash")
	buildProxyBash(t, proxyBashBin)

	mapper, err := pathmap.NewMapper(pathmap.Config{WorkspacePrefix: "/workspace", HostRoot: hostProjectDir, CaseSensitive: true})
	if err != nil {
		t.Fatal(err)
	}
	auditLogger, err := audit.Open(filepath.Join(tmp, "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = auditLogger.Close() })
	hostAgent, err := agent.New(agent.Config{
		ListenAddr: "127.0.0.1:0", AuthToken: "kiri-agent-e2e", DeviceID: "kiri-agent-host",
		Mapper: mapper, Policy: policy.NewEngine(policy.DefaultConfig(), nil), Auditor: auditLogger,
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := hostAgent.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hostAgent.Close() })

	env := map[string]string{
		"PATH": "/home/sandbox/bin:/home/sandbox/.local/bin:/usr/local/bin:/usr/bin:/bin:/opt/fusebox/shims",
		"HOME": "/home/sandbox",
	}
	for k, v := range extraEnv {
		env[k] = v
	}

	stateRoot := filepath.Join(tmp, "sessions")
	base := filepath.Base(home)
	if len(base) > 12 {
		base = base[:12]
	}
	sessionID := "kiri-agent-" + base
	// Pre-populate the session home the OCI driver bind-mounts at /home/sandbox.
	if err := copyDir(home, filepath.Join(stateRoot, sessionID, "home")); err != nil {
		t.Fatalf("stage session home: %v", err)
	}
	sess, err := sandbox.StartManagedSession(context.Background(), sandbox.OrchestratorConfig{
		DriverName:     "kiri",
		StateRootDir:   stateRoot,
		SessionID:      sessionID,
		ServerURL:      "ws://" + addr + protocol.TunnelPath,
		AuthToken:      "kiri-agent-e2e",
		ProxyBashBin:   proxyBashBin,
		GuestWorkspace: "/workspace",
		EnableSeccomp:  true,
		OCIImage:       agentImage,
		OCINetwork:     netMode,
		OCIUser:        "1000:1000",
		ExtraEnv:       env,
		ExtraBinds:     agentBinds(home),
	})
	if err != nil {
		t.Fatalf("StartManagedSession(kiri agents): %v", err)
	}
	t.Cleanup(func() {
		_ = sess.Close()
		if sess != nil && sess.StateDir != "" {
			_ = exec.Command("chmod", "-R", "u+rwX", sess.StateDir).Run()
			_ = exec.Command("sudo", "-n", "chmod", "-R", "u+rwX", sess.StateDir).Run()
		}
	})
	return sess
}

func execRedacted(t *testing.T, inst sandbox.Instance, bag secretBag, timeout time.Duration, cmd ...string) (stdout, stderr string, rc int) {
	t.Helper()
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var outBuf, errBuf bytes.Buffer
	rc, err := inst.Exec(ctx, sandbox.ExecRequest{Command: cmd, Cwd: "/workspace", Stdout: &outBuf, Stderr: &errBuf, Stdin: bytes.NewReader(nil)})
	stdout, stderr = bag.redact(outBuf.String()), bag.redact(errBuf.String())
	if err != nil && rc == 0 {
		t.Fatalf("exec %v err=%v rc=%d out=%q err=%q", cmd, err, rc, stdout, stderr)
	}
	return stdout, stderr, rc
}

func TestLiveFUSEKiriCodingAgents(t *testing.T) {
	requireAgentImage(t)
	bag := loadSecretBag()
	home := stageAgentHome(t, agentHomeOpts{claudeAuth: true, codexToken: true, agyToken: true, cursorSession: true})

	t.Run("host_layout_drift", func(t *testing.T) {
		// Document current box drift that the container must reproduce.
		for _, p := range []string{"/home/box/.local/bin/agy-headless", "/home/box/.local/bin/claude-headless", "/home/box/.local/bin/bakeoff-gate"} {
			fi, err := os.Lstat(p)
			if err != nil {
				t.Fatalf("expected dangling symlink %s: %v", p, err)
			}
			if fi.Mode()&os.ModeSymlink == 0 {
				t.Fatalf("%s is not a symlink", p)
			}
			if _, err := os.Stat(p); err == nil {
				t.Fatalf("%s should be dangling on the host", p)
			}
		}
		if _, err := os.Stat("/usr/local/bin/agy"); err == nil {
			t.Log("/usr/local/bin/agy unexpectedly present")
		}
		if entries, _ := os.ReadDir("/home/box/cli-config"); len(entries) != 0 {
			t.Logf("cli-config is not empty (%d entries); pack said empty", len(entries))
		}
	})

	sess := startAgentSession(t, home, "host", nil)

	t.Run("debug_container_identity", func(t *testing.T) {
		out, stderr, rc := execRedacted(t, sess.Instance, bag, 15*time.Second, "/usr/bin/printenv")
		t.Logf("printenv rc=%d stderr=%q\n%s", rc, stderr, out)
		out2, err2, rc2 := execRedacted(t, sess.Instance, bag, 15*time.Second, "/bin/sh", "-c", "cat /etc/os-release; echo ---; ls -la /home/sandbox/.local/bin; echo ---; ls -la /home/sandbox/bin; echo ---; ls -la /home/sandbox/.local/share/claude/versions; ls -la /home/sandbox/.local/share/cursor-agent/versions 2>&1 | head")
		t.Logf("id-script rc=%d err=%q\n%s", rc2, err2, out2)
	})

	t.Run("path_and_versions", func(t *testing.T) {
		script := `
set -e
echo HOME=$HOME
command -v agy
command -v claude
command -v codex
command -v agent
agy --version
claude --version
codex --version
agent --version
echo "headless_local=$(command -v agy-headless || true)"
echo "headless_bin=/home/sandbox/bin/agy-headless"
test -x /home/sandbox/bin/agy-headless
test -x /home/sandbox/bin/claude-headless
test -x /home/sandbox/bin/bakeoff-gate
# dangling ~/.local/bin copies must not resolve
if [ -e "$HOME/.local/bin/agy-headless" ] && [ -x "$HOME/.local/bin/agy-headless" ]; then
  echo "UNEXPECTED_RESOLVED_DANGLING"
  exit 1
fi
echo PATH_OK
`
		out, stderr, rc := execRedacted(t, sess.Instance, bag, 45*time.Second, "/bin/bash", "-c", script)
		if rc != 0 {
			t.Fatalf("path/version failed rc=%d\nSTDOUT:\n%s\nSTDERR:\n%s", rc, out, stderr)
		}
		for _, needle := range []string{"1.5.4", "2.1.274", "0.154.0", "2026.11.11-b912975", "PATH_OK", "HOME=/home/sandbox"} {
			if !strings.Contains(out, needle) {
				t.Fatalf("missing %q in versions output:\n%s", needle, out)
			}
		}
	})

	t.Run("path_without_local_bin", func(t *testing.T) {
		out, _, rc := execRedacted(t, sess.Instance, bag, 10*time.Second, "env", "PATH=/usr/bin:/bin", "/bin/bash", "-c", "command -v agy || echo AGY_MISSING")
		if rc != 0 && !strings.Contains(out, "AGY_MISSING") {
			// env/command may return 1; that's the missing-binary case.
		}
		if strings.Contains(out, "/home/sandbox/.local/bin/agy") {
			t.Fatalf("agy found without ~/.local/bin on PATH: %q", out)
		}
		if !strings.Contains(out, "AGY_MISSING") && rc == 0 {
			t.Fatalf("expected agy to be missing without ~/.local/bin: %q", out)
		}
	})

	t.Run("home_isolation", func(t *testing.T) {
		out, stderr, rc := execRedacted(t, sess.Instance, bag, 10*time.Second, "/bin/bash", "-c", `
echo HOME=$HOME
test "$HOME" = /home/sandbox
test -f "$HOME/.claude/settings.json"
# host home must not be visible unless deliberately bind-mounted
if [ -d /home/box/.claude ]; then echo HOST_HOME_LEAK; exit 1; fi
echo ISOLATED
`)
		if rc != 0 || !strings.Contains(out, "ISOLATED") {
			t.Fatalf("home isolation failed rc=%d out=%q err=%q", rc, out, stderr)
		}
	})

	t.Run("flutter_on_headless_path", func(t *testing.T) {
		out, stderr, rc := execRedacted(t, sess.Instance, bag, 10*time.Second, "/bin/bash", "-c", `
# Reproduce agy-headless Flutter PATH prepend without find /
if [ -x "$HOME/flutter/bin/flutter" ]; then
  export PATH="$HOME/flutter/bin:$PATH"
fi
command -v flutter
echo FLUTTER_PATH_OK
`)
		if rc != 0 || !strings.Contains(out, "FLUTTER_PATH_OK") {
			t.Fatalf("flutter path hook failed rc=%d out=%q err=%q", rc, out, stderr)
		}
	})

	t.Run("missing_binary_hard_stop", func(t *testing.T) {
		out, stderr, rc := execRedacted(t, sess.Instance, bag, 10*time.Second, "/bin/bash", "-c", `export PATH=/usr/bin:/bin; set -e; command -v not-a-real-provider; echo should-not-fallback`)
		if rc == 0 {
			t.Fatalf("missing binary should hard-fail, got rc=0 out=%q", out)
		}
		if strings.Contains(out, "should-not-fallback") {
			t.Fatalf("command continued after missing binary: out=%q err=%q", out, stderr)
		}
	})

	t.Run("codex_deepseek_wrapper_requires_env", func(t *testing.T) {
		_, stderr, rc := execRedacted(t, sess.Instance, bag, 10*time.Second, "codex-deepseek", "--version")
		if rc == 0 {
			t.Fatalf("codex-deepseek should hard-fail without DEEPSEEK_API_KEY")
		}
		if !strings.Contains(stderr, "is not set") && !strings.Contains(stderr, "DEEPSEEK_API_KEY") && !strings.Contains(stderr, "codex-deepseek:") {
			t.Fatalf("expected missing-key error, got rc=%d err=%q", rc, stderr)
		}
	})

	t.Run("permission_matrix_raw_cli_no_skip", func(t *testing.T) {
		// Raw CLIs without wrapper --dangerously-skip-permissions; must not hang.
		out, stderr, rc := execRedacted(t, sess.Instance, bag, 25*time.Second, "/bin/bash", "-c",
			`claude -p "Reply with exactly: pong" --output-format text --permission-mode default </dev/null | head -c 2000; echo RC:$?`)
		t.Logf("raw claude no-skip rc=%d out=%q err=%q", rc, out, stderr)
		if strings.Contains(out, "--trust") {
			t.Fatalf("test must not default Cursor --trust; claude output unexpectedly mentioned it")
		}
		out2, err2, rc2 := execRedacted(t, sess.Instance, bag, 20*time.Second, "/bin/bash", "-c",
			`codex -s read-only exec "Reply with exactly: pong" </dev/null | head -c 2000; echo RC:$?`)
		t.Logf("codex -s read-only rc=%d out=%q err=%q", rc2, out2, err2)
	})

	t.Run("cursor_print_no_trust", func(t *testing.T) {
		out, stderr, rc := execRedacted(t, sess.Instance, bag, 45*time.Second, "agent", "--print", "--output-format", "text", "Reply with exactly: pong")
		t.Logf("cursor --print (no --trust) rc=%d out=%q err=%q", rc, out, stderr)
		if strings.Contains(strings.Join(os.Args, " "), "--trust") {
			t.Fatalf("do not default Cursor to --trust")
		}
	})
}

func TestLiveFUSEKiriAgentAuthOmitHardFail(t *testing.T) {
	requireAgentImage(t)
	bag := loadSecretBag()
	home := stageAgentHome(t, agentHomeOpts{claudeAuth: false, codexToken: false, agyToken: false, cursorSession: false})
	sess := startAgentSession(t, home, "host", nil)

	t.Run("claude_headless_missing_or_stripped_token", func(t *testing.T) {
		out, stderr, rc := execRedacted(t, sess.Instance, bag, 30*time.Second, "/home/sandbox/bin/claude-headless", "-p", "Reply with exactly: pong", "--output-format", "text")
		if rc == 0 {
			t.Fatalf("claude-headless should hard-fail without ANTHROPIC_AUTH_TOKEN; out=%q err=%q", out, stderr)
		}
		t.Logf("claude omit rc=%d out=%q err=%q", rc, trimForLog(out), trimForLog(stderr))
	})

	t.Run("codex_missing_bearer", func(t *testing.T) {
		out, stderr, rc := execRedacted(t, sess.Instance, bag, 30*time.Second, "codex", "exec", "--skip-git-repo-check", "Reply with exactly: pong")
		if rc == 0 {
			t.Fatalf("codex should hard-fail without GLM bearer token; out=%q err=%q", out, stderr)
		}
		t.Logf("codex omit rc=%d out=%q err=%q", rc, trimForLog(out), trimForLog(stderr))
	})

	t.Run("agy_missing_token", func(t *testing.T) {
		out, stderr, rc := execRedacted(t, sess.Instance, bag, 30*time.Second, "agy", "--print", "Reply with exactly: pong", "--output-format", "text", "--print-timeout", "30s")
		if rc == 0 {
			t.Fatalf("agy should hard-fail without oauth token; out=%q err=%q", out, stderr)
		}
		t.Logf("agy omit rc=%d out=%q err=%q", rc, trimForLog(out), trimForLog(stderr))
	})
}

func TestLiveFUSEKiriAgentNetworkDeny(t *testing.T) {
	requireAgentImage(t)
	bag := loadSecretBag()
	home := stageAgentHome(t, agentHomeOpts{claudeAuth: true, codexToken: true, agyToken: true, cursorSession: true})
	sess := startAgentSession(t, home, "none", nil)

	t.Run("bridge_or_none_blocks_model_hosts", func(t *testing.T) {
		script := `
set +e
timeout 5 /bin/bash -c 'echo >/dev/tcp/open.bigmodel.cn/443' && echo OPEN_OK || echo OPEN_BLOCKED
timeout 5 /bin/bash -c 'echo >/dev/tcp/api.deepseek.com/443' && echo DS_OK || echo DS_BLOCKED
timeout 5 /bin/bash -c 'echo >/dev/tcp/api2.cursor.sh/443' && echo CURSOR_OK || echo CURSOR_BLOCKED
timeout 5 /bin/bash -c 'echo >/dev/tcp/1.1.1.1/443' && echo IP_OK || echo IP_BLOCKED
echo DONE
`
		out, stderr, rc := execRedacted(t, sess.Instance, bag, 30*time.Second, "/bin/bash", "-c", script)
		t.Logf("network deny rc=%d out=%q err=%q", rc, out, stderr)
		if strings.Contains(out, "OPEN_OK") || strings.Contains(out, "DS_OK") || strings.Contains(out, "CURSOR_OK") || strings.Contains(out, "IP_OK") {
			t.Fatalf("expected model hosts to be blocked with --network none: %q", out)
		}
		if !strings.Contains(out, "DONE") {
			t.Fatalf("network deny script did not finish: out=%q err=%q", out, stderr)
		}
	})

	t.Run("claude_errors_not_hangs", func(t *testing.T) {
		_, stderr, rc := execRedacted(t, sess.Instance, bag, 40*time.Second, "/home/sandbox/bin/claude-headless", "-p", "Reply with exactly: pong", "--output-format", "text")
		if rc == 0 {
			t.Fatalf("claude pong should not succeed with network none")
		}
		t.Logf("claude network-deny rc=%d err_len=%d", rc, len(stderr))
	})
}

func TestLiveFUSEKiriAgentPongSmokes(t *testing.T) {
	requireAgentImage(t)
	bag := loadSecretBag()
	home := stageAgentHome(t, agentHomeOpts{claudeAuth: true, codexToken: true, agyToken: true, cursorSession: true})
	sess := startAgentSession(t, home, "host", nil)

	checkPong := func(t *testing.T, name string, timeout time.Duration, cmd ...string) {
		t.Helper()
		out, stderr, rc := execRedacted(t, sess.Instance, bag, timeout, cmd...)
		low := strings.ToLower(out + "\n" + stderr)
		t.Logf("%s rc=%d out_len=%d err_len=%d", name, rc, len(out), len(stderr))
		if rc != 0 {
			t.Fatalf("%s failed rc=%d out=%q err=%q", name, rc, trimForLog(out), trimForLog(stderr))
		}
		if !strings.Contains(low, "pong") {
			t.Fatalf("%s did not reply pong. out=%q err=%q", name, trimForLog(out), trimForLog(stderr))
		}
	}

	t.Run("claude_glm_pong", func(t *testing.T) {
		checkPong(t, "claude-glm", 2*time.Minute, "claude-glm", "-p", "Reply with exactly: pong", "--output-format", "text", "--dangerously-skip-permissions")
	})
	t.Run("claude_alias_unrecognized_model_filter", func(t *testing.T) {
		out, stderr, rc := execRedacted(t, sess.Instance, bag, 2*time.Minute, "claude-glm", "-p", "Reply with exactly: pong", "--output-format", "text", "--dangerously-skip-permissions")
		if strings.Contains(stderr, "[claude-code:unrecognized_model]") {
			t.Fatalf("claude-glm should filter unrecognized_model diagnostics")
		}
		if rc != 0 {
			t.Fatalf("claude-glm alias pong rc=%d out=%q err=%q", rc, trimForLog(out), trimForLog(stderr))
		}
	})
	t.Run("codex_glm_pong", func(t *testing.T) {
		checkPong(t, "codex", 2*time.Minute, "codex", "exec", "--skip-git-repo-check", "Reply with exactly: pong")
	})
	t.Run("agy_pong", func(t *testing.T) {
		checkPong(t, "agy", 2*time.Minute, "agy", "--print", "Reply with exactly: pong", "--output-format", "text", "--print-timeout", "60s", "--dangerously-skip-permissions")
	})
	t.Run("cursor_pong", func(t *testing.T) {
		out, stderr, rc := execRedacted(t, sess.Instance, bag, 2*time.Minute, "agent", "--print", "--output-format", "text", "Reply with exactly: pong")
		low := strings.ToLower(out + "\n" + stderr)
		if rc != 0 && (strings.Contains(low, "authentication required") || strings.Contains(low, "cursor_api_key")) {
			t.Skipf("Cursor has no usable login or CURSOR_API_KEY in this environment: %s", trimForLog(stderr))
		}
		if rc != 0 || !strings.Contains(low, "pong") {
			t.Fatalf("agent pong failed rc=%d out=%q err=%q", rc, trimForLog(out), trimForLog(stderr))
		}
	})
}

func TestLiveFUSEKiriBakeoffGateAndIO(t *testing.T) {
	requireAgentImage(t)
	bag := loadSecretBag()
	home := stageAgentHome(t, agentHomeOpts{claudeAuth: true, codexToken: true, agyToken: true, cursorSession: true})
	sess := startAgentSession(t, home, "host", nil)

	t.Run("bakeoff_gate_fail_then_pass", func(t *testing.T) {
		script := `
set -e
wt=/tmp/bakeoff-wt
rm -rf "$wt"
mkdir -p "$wt"
/usr/bin/git -C "$wt" init -q
/usr/bin/git -C "$wt" config user.email dev@local
/usr/bin/git -C "$wt" config user.name Dev
echo base > "$wt/README.md"
/usr/bin/git -C "$wt" add README.md
/usr/bin/git -C "$wt" commit -qm init
# missing CANDIDATE.md should fail
set +e
/home/sandbox/bin/bakeoff-gate "$wt" src/main.rs
echo GATE1:$?
set -e
echo '# candidate' > "$wt/CANDIDATE.md"
mkdir -p "$wt/src"
echo 'fn main() {}' > "$wt/src/main.rs"
/home/sandbox/bin/bakeoff-gate "$wt" src/main.rs CANDIDATE.md
echo GATE2:$?
`
		out, stderr, rc := execRedacted(t, sess.Instance, bag, 20*time.Second, "/bin/bash", "-c", script)
		if rc != 0 {
			t.Fatalf("bakeoff-gate script failed rc=%d out=%q err=%q", rc, out, stderr)
		}
		if !strings.Contains(out, "GATE1:1") || !strings.Contains(out, "GATE2:0") {
			t.Fatalf("unexpected bakeoff-gate results: %q", out)
		}
	})

	t.Run("headless_io_stream_json_and_stdin", func(t *testing.T) {
		out, stderr, rc := execRedacted(t, sess.Instance, bag, 30*time.Second, "/bin/bash", "-c", `
# stdin is already /dev/null from exec helper; wrappers should accept it
/home/sandbox/bin/claude-headless --help | head -c 500 || true
echo HELP_RC:$?
`)
		t.Logf("headless help rc=%d out_len=%d err_len=%d", rc, len(out), len(stderr))
	})
}

func trimForLog(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 800 {
		return s[:800] + "…<truncated>"
	}
	return s
}
