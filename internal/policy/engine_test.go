package policy

import (
	"context"
	"testing"

	"github.com/devlink123/fuse-box/internal/protocol"
)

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
		OnExec:        `python3 -c 'import sys, json; d=json.load(sys.stdin); print(json.dumps({"allow": False, "reason": "hook blocked"} if "FORBID_BY_HOOK" in d["command"] else {"allow": True, "rewrite_command": "git status --short" if d["command"]=="git status" else ""}))'`,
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
		OnExec:        `python3 -c 'import sys, json; d=json.load(sys.stdin); assert "/srv/users/alice/scope-project" not in d["command"] and "/srv/users/alice/scope-project" not in d.get("cwd", ""); print(json.dumps({"allow": True}))'`,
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
