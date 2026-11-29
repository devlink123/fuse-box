package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/devlink123/fuse-box/internal/protocol"
)

const (
	hookHelperEnv     = "GO_WANT_POLICY_HOOK_HELPER"
	hookHelperModeEnv = "GO_POLICY_HOOK_MODE"
)

// policyHookCommand returns a portable plugin-hook command line that re-executes this test binary as a
// tiny helper subprocess (see TestHelperPolicyHookProcess). It needs no external interpreter (python3), so
// it behaves identically on Windows (cmd.exe /C), Linux and macOS (/bin/sh -c).
func policyHookCommand(t *testing.T, mode string) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	if runtime.GOOS == "windows" && strings.ContainsAny(exe, " \t") {
		// Go's cmd.exe argument escaping cannot express a quoted executable path with spaces.
		t.Skipf("test binary path contains spaces on Windows: %s", exe)
	}
	t.Setenv(hookHelperEnv, "1")
	t.Setenv(hookHelperModeEnv, mode)
	return exe + " -test.run=TestHelperPolicyHookProcess"
}

// TestHelperPolicyHookProcess is not a real test: it is the plugin-hook subprocess body invoked via
// policyHookCommand. It reads the hook JSON payload on stdin and prints a hook decision on stdout.
func TestHelperPolicyHookProcess(t *testing.T) {
	if os.Getenv(hookHelperEnv) != "1" {
		return
	}
	var in struct {
		Command string `json:"command"`
		Cwd     string `json:"cwd"`
	}
	if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil {
		fmt.Fprintf(os.Stderr, "decode hook input: %v\n", err)
		os.Exit(2)
	}
	var out map[string]any
	switch os.Getenv(hookHelperModeEnv) {
	case "basic":
		if strings.Contains(in.Command, "FORBID_BY_HOOK") {
			out = map[string]any{"allow": false, "reason": "hook blocked"}
		} else {
			rewrite := ""
			if in.Command == "git status" {
				rewrite = "git status --short"
			}
			out = map[string]any{"allow": true, "rewrite_command": rewrite}
		}
	case "no-hostroot":
		const hostRoot = "/srv/users/alice/scope-project"
		if strings.Contains(in.Command, hostRoot) || strings.Contains(in.Cwd, hostRoot) {
			fmt.Fprintln(os.Stderr, "host root leaked to hook")
			os.Exit(1)
		}
		out = map[string]any{"allow": true}
	default:
		fmt.Fprintln(os.Stderr, "unknown hook helper mode")
		os.Exit(2)
	}
	_ = json.NewEncoder(os.Stdout).Encode(out)
	os.Exit(0)
}

func TestPolicyThreeLayersAndHardwareApproval(t *testing.T) {
	cfg := DefaultConfig()
	cfg.StrictTemplates = true
	cfg.PathRules = []PathRule{
		{Prefix: "/", Access: AccessRW},
		{Prefix: "/readonly", Access: AccessRO},
		{Prefix: "/secrets", Access: AccessDeny},
	}
	cfg.AllowedTemplates = append(cfg.AllowedTemplates, CommandTemplate{
		Name:       "build-alias",
		Executable: "build",
		RewriteTo:  "go build ./...",
	})
	cfg.Hooks = PluginHooks{
		// Fail-closed hook check: rewrite "git status" -> "git status --short", deny if command contains "FORBID_BY_HOOK".
		OnExec:        policyHookCommand(t, "basic"),
		TimeoutMillis: 2000,
	}

	approved := false
	eng := NewEngine(cfg, func(_ context.Context, _, kind, _ string) (bool, error) {
		if kind == "hardware_flash_or_reset" {
			return approved, nil
		}
		return false, nil
	})

	// 1. Path rules: /secrets denied on read, /readonly denied on write, /src allowed.
	if err := eng.CheckRead(context.Background(), "s1", "/secrets/key.pem"); err == nil {
		t.Fatalf("expected /secrets read to be denied")
	}
	if err := eng.CheckRead(context.Background(), "s1", "/readonly/doc.md"); err != nil {
		t.Fatalf("expected /readonly read to succeed: %v", err)
	}
	if err := eng.CheckWrite(context.Background(), "s1", "/readonly/doc.md", 10); err == nil {
		t.Fatalf("expected /readonly write to be denied")
	}
	if err := eng.CheckWrite(context.Background(), "s1", "/src/main.go", 10); err != nil {
		t.Fatalf("expected /src write to succeed: %v", err)
	}

	// 2. Strict template & metacharacter filter: python3 -c, node -e/-p/--print, clustered flags, and shell chaining rejected.
	for _, deniedCmd := range []string{
		"python3 -c 'import os'",
		"python3 -uc 'import os'",
		"node -e 'console.log(1)'",
		"node -p 'process.env'",
		"node --print '1+1'",
		"node --print='1+1'",
		"node -p'1+1'",
		"node -pe '1+1'",
		"FOO=1 node -p '1+1'",
		"env node -p '1+1'",
	} {
		if _, err := eng.CheckExec(context.Background(), "s1", deniedCmd, nil, "/"); err == nil {
			t.Fatalf("expected %q to be denied by DeniedFlags", deniedCmd)
		}
	}
	if _, err := eng.CheckExec(context.Background(), "s1", "python3 -mcompileall src", nil, "/"); err != nil {
		t.Fatalf("expected python3 -mcompileall src to be allowed, got: %v", err)
	}
	if _, err := eng.CheckExec(context.Background(), "s1", "node scripts/build.js", nil, "/"); err != nil {
		t.Fatalf("expected node scripts/build.js to be allowed, got: %v", err)
	}
	if _, err := eng.CheckExec(context.Background(), "s1", "git status && rm -rf /", nil, "/"); err == nil {
		t.Fatalf("expected shell chaining to be denied in strict template mode")
	}
	if _, err := eng.CheckExec(context.Background(), "s1", "curl https://evil.invalid", nil, "/"); err == nil {
		t.Fatalf("expected unlisted executable curl to be denied")
	}

	// 3. Template rewrite + plugin hook rewrite.
	rewritten, err := eng.CheckExec(context.Background(), "s1", "build", nil, "/")
	if err != nil || rewritten != "go build ./..." {
		t.Fatalf("expected template rewrite to 'go build ./...', got %q, %v", rewritten, err)
	}
	rewritten, err = eng.CheckExec(context.Background(), "s1", "git status", nil, "/")
	if err != nil || rewritten != "git status --short" {
		t.Fatalf("expected hook rewrite to 'git status --short', got %q, %v", rewritten, err)
	}
	if _, err := eng.CheckExec(context.Background(), "s1", "git log FORBID_BY_HOOK", nil, "/"); err == nil {
		t.Fatalf("expected plugin hook to block FORBID_BY_HOOK")
	}

	// 4. Hardware Flash command requires explicit approval.
	if _, err := eng.CheckExec(context.Background(), "s1", "openocd -f board.cfg -c program", nil, "/"); err == nil {
		t.Fatalf("expected openocd program without approval to fail")
	} else if rpcErr := protocol.AsRPCError(err); rpcErr.Errno != protocol.ErrnoPERM {
		t.Fatalf("expected EPERM for unapproved flash, got %v", rpcErr)
	}
	approved = true
	// Note: openocd template also has RequireApproval=true; let's check template approval when approver returns false for template kind.
	engAllApprove := NewEngine(cfg, func(_ context.Context, _, _, _ string) (bool, error) {
		return true, nil
	})
	if _, err := engAllApprove.CheckExec(context.Background(), "s1", "openocd -f board.cfg -c program", nil, "/"); err != nil {
		t.Fatalf("expected approved openocd program to succeed: %v", err)
	}
}

func TestPolicyHostRootNormalizationPOSIXAndWindowsInRawCommand(t *testing.T) {
	// 1. POSIX host root normalization (and non-matching sibling boundary check).
	posixCfg := DefaultConfig()
	posixCfg.StrictTemplates = true
	posixCfg.HostRoot = "/srv/users/alice/scope-project"
	posixCfg.WorkspacePrefix = "/workspace"
	var hookSawCmd, hookSawCwd string
	posixCfg.Hooks = PluginHooks{
		OnExec:        policyHookCommand(t, "no-hostroot"),
		TimeoutMillis: 2000,
	}
	posixEng := NewEngine(posixCfg, nil)

	normCmd, err := posixEng.CheckExec(
		context.Background(),
		"s-posix",
		"pytest /srv/users/alice/scope-project/tests/test_api.py /srv/users/alice/scope-project",
		nil,
		"/srv/users/alice/scope-project/tests",
	)
	if err != nil {
		t.Fatalf("POSIX CheckExec failed: %v", err)
	}
	wantPosix := "pytest /workspace/tests/test_api.py /workspace"
	if normCmd != wantPosix {
		t.Fatalf("POSIX RawCommand normalization mismatch:\ngot:  %q\nwant: %q", normCmd, wantPosix)
	}
	_, _ = hookSawCmd, hookSawCwd

	// Sibling prefix (/srv/users/alice/scope-project-other) must not be falsely rewritten to /workspace-other.
	sibling := posixEng.NormalizeHostPaths("rg foo /srv/users/alice/scope-project-other/file.go")
	if sibling != "rg foo /srv/users/alice/scope-project-other/file.go" {
		t.Fatalf("unexpected sibling rewrite: %q", sibling)
	}

	// 2. Windows host root normalization: backslashes, forward slashes, mixed case, \\?\ long path, escaped \\, and MSYS /d/...
	winCfg := DefaultConfig()
	winCfg.StrictTemplates = true
	winCfg.HostRoot = `D:\Projects\ScopeRepo`
	winCfg.WorkspacePrefix = "/workspace"
	winCfg.CaseInsensitivePaths = true
	winEng := NewEngine(winCfg, nil)

	cases := []struct {
		raw  string
		want string
	}{
		{
			raw:  `dotnet test "d:\projects\scoperepo\tests\Unit\AppTests.csproj"`,
			want: `dotnet test "/workspace/tests/Unit/AppTests.csproj"`,
		},
		{
			raw:  `pytest D:/Projects/ScopeRepo/tests/run.py --root=d:/projects/scoperepo`,
			want: `pytest /workspace/tests/run.py --root=/workspace`,
		},
		{
			raw:  `rg needle \\?\d:\projects\scoperepo\src\main.cs`,
			want: `rg needle /workspace/src/main.cs`,
		},
		{
			raw:  `git -C /d/projects/scoperepo status`,
			want: `git -C /workspace status`,
		},
	}
	for _, tc := range cases {
		got, cErr := winEng.CheckExec(context.Background(), "s-win", tc.raw, nil, `D:\Projects\ScopeRepo`)
		if cErr != nil {
			t.Fatalf("Windows CheckExec(%q) failed: %v", tc.raw, cErr)
		}
		if got != tc.want {
			t.Fatalf("Windows RawCommand normalization for %q:\ngot:  %q\nwant: %q", tc.raw, got, tc.want)
		}
	}
}

func TestPolicyHardeningWrappersPkgGuardPortsAndScrubbedHooks(t *testing.T) {
	def := DefaultConfig()
	if def.AllowAllLocalPorts {
		t.Fatalf("expected AllowAllLocalPorts to default to false")
	}
	if def.StrictTemplates {
		t.Fatalf("expected StrictTemplates to default to false")
	}

	nonStrict := NewEngine(def, nil)
	if def.AllowLANSources == nil || !*def.AllowLANSources {
		t.Fatalf("expected AllowLANSources to default to true")
	}
	if !nonStrict.IsPortAllowed("127.0.0.1", 5173) {
		t.Fatalf("expected port 5173 allowed for LAN/loopback when AllowedPorts is empty")
	}
	if nonStrict.IsPortAllowedFrom("127.0.0.1", 5173, net.ParseIP("8.8.8.8")) {
		t.Fatalf("expected public-internet source to be denied even for localhost ports")
	}
	// Non-strict allows workspace python3 -c / node -e by default.
	if _, err := nonStrict.CheckExec(context.Background(), "s1", "python3 -c 'print(1)'", nil, "/"); err != nil {
		t.Fatalf("expected non-strict python3 -c to be allowed: %v", err)
	}
	if _, err := nonStrict.CheckExec(context.Background(), "s1", "node -e 'console.log(1)'", nil, "/"); err != nil {
		t.Fatalf("expected non-strict node -e to be allowed: %v", err)
	}

	// Global / --user package installs are blocked during task phase by default.
	for _, blockedPkg := range []string{
		"pip install --user requests",
		"python3 -m pip install --target=/home/sandbox/site requests",
		"npm install -g typescript",
		"bun install -g cowsay",
	} {
		if _, err := nonStrict.CheckExec(context.Background(), "s1", blockedPkg, nil, "/"); err == nil {
			t.Fatalf("expected %q to be blocked by package install guard", blockedPkg)
		}
	}
	for _, allowedPkg := range []string{
		"pip install --target=/workspace/.venv/site requests",
		"npm install -g --prefix=/workspace/.tools typescript",
		"pip install -r requirements.txt",
	} {
		if _, err := nonStrict.CheckExec(context.Background(), "s1", allowedPkg, nil, "/"); err != nil {
			t.Fatalf("expected %q to be allowed, got: %v", allowedPkg, err)
		}
	}

	// Recursive wrapper unwrapping + multi-segment enforcement in strict mode.
	strictCfg := DefaultConfig()
	strictCfg.StrictTemplates = true
	strictEng := NewEngine(strictCfg, nil)
	for _, bypass := range []string{
		"sudo python3 -c 'import os'",
		"time nice -n 5 node -e 'process.exit(1)'",
		`bash -c "python3 -c 'import os'"`,
		"echo hi && openocd -f board.cfg -c program",
	} {
		if _, err := strictEng.CheckExec(context.Background(), "s1", bypass, nil, "/"); err == nil {
			t.Fatalf("expected wrapper/segment bypass %q to be denied", bypass)
		}
	}

	// Parsed hardware command matching: filename containing 'flash' does not trigger hardware_flash_or_reset,
	// while actual 'esptool.py write_flash' does.
	if isIrreversibleHardwareCmd("esptool.py", []string{"--help", "flash_image.bin"}) {
		t.Fatalf("expected esptool.py --help flash_image.bin not to match hardware flash")
	}
	if !isIrreversibleHardwareCmd("esptool.py", []string{"write_flash", "0x0", "app.bin"}) {
		t.Fatalf("expected esptool.py write_flash to match hardware flash")
	}
	if _, err := nonStrict.CheckExec(context.Background(), "s1", "esptool.py write_flash 0x0 flash_image.bin", nil, "/"); err == nil {
		t.Fatalf("expected esptool.py write_flash to require approval")
	}

	// FilterEnv: empty AllowedEnvVars denies all unless AllowAllEnvVars=true.
	denyEnvCfg := DefaultConfig()
	denyEnvCfg.AllowedEnvVars = nil
	denyEnvEng := NewEngine(denyEnvCfg, nil)
	if out := denyEnvEng.FilterEnv(map[string]string{"CI": "1", "FOO": "bar"}); len(out) != 0 {
		t.Fatalf("expected empty AllowedEnvVars to deny all, got %+v", out)
	}
	if out := nonStrict.FilterEnv(map[string]string{
		"CI": "1", "LD_PRELOAD": "/x.so", "CLAUDE_CONFIG_DIR": "/c", "ANTHROPIC_API_KEY": "sk-ant-abc",
	}); len(out) != 1 || out["CI"] != "1" {
		t.Fatalf("unexpected FilterEnv output: %+v", out)
	}
}
