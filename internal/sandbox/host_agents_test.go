package sandbox

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestResolveHostAgentBindsNarrowVersionDirsAndNodeCompanion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink & executable bit layout test")
	}

	fakeHome := t.TempDir()
	// 1. Native versioned claude: ~/.local/bin/claude -> ~/.local/share/claude/versions/2.1.332
	claudeVerDir := filepath.Join(fakeHome, ".local", "share", "claude", "versions")
	if err := os.MkdirAll(claudeVerDir, 0755); err != nil {
		t.Fatal(err)
	}
	claudeBin := filepath.Join(claudeVerDir, "2.1.332")
	if err := os.WriteFile(claudeBin, []byte("#!/bin/sh\necho claude-ok\n"), 0755); err != nil {
		t.Fatal(err)
	}
	localBin := filepath.Join(fakeHome, ".local", "bin")
	if err := os.MkdirAll(localBin, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "share", "claude", "versions", "2.1.332"), filepath.Join(localBin, "claude")); err != nil {
		t.Fatal(err)
	}

	// 2. Cursor-agent version dir: ~/.local/bin/cursor-agent -> ~/.local/share/cursor-agent/versions/v1/cursor-agent
	cursorVerDir := filepath.Join(fakeHome, ".local", "share", "cursor-agent", "versions", "v1")
	if err := os.MkdirAll(cursorVerDir, 0755); err != nil {
		t.Fatal(err)
	}
	cursorBin := filepath.Join(cursorVerDir, "cursor-agent")
	if err := os.WriteFile(cursorBin, []byte("#!/bin/sh\necho cursor-ok\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "share", "cursor-agent", "versions", "v1", "cursor-agent"), filepath.Join(localBin, "cursor-agent")); err != nil {
		t.Fatal(err)
	}

	// 3. Node-based codex under npm prefix + nvm node runtime
	nvmNodeBin := filepath.Join(fakeHome, ".nvm", "versions", "node", "v24.16.0", "bin")
	if err := os.MkdirAll(nvmNodeBin, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nvmNodeBin, "node"), []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	codexPkg := filepath.Join(t.TempDir(), "codex-pkg")
	codexJS := filepath.Join(codexPkg, "node_modules", "@openai", "codex", "cli.js")
	if err := os.MkdirAll(filepath.Dir(codexJS), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(codexJS, []byte("#!/usr/bin/env node\nconsole.log('ok')\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(codexJS, filepath.Join(localBin, "codex")); err != nil {
		t.Fatal(err)
	}

	binds, links, pathDirs, warns, err := ResolveHostAgentBinds(HostAgentResolveOptions{
		AutoDiscover: true,
		HostHome:     fakeHome,
		PathEnv:      nvmNodeBin,
		DriverName:   "kiri",
		OCIUserns:    "host",
	})
	if err != nil {
		t.Fatalf("ResolveHostAgentBinds: %v (warns=%v)", err, warns)
	}

	// Verify narrow binds only (NEVER fakeHome), all ReadOnly, never under /tmp.
	byGuest := make(map[string]BindMount, len(binds))
	for _, b := range binds {
		if !b.ReadOnly {
			t.Fatalf("expected ReadOnly bind for %+v", b)
		}
		if samePath(b.Host, fakeHome) {
			t.Fatalf("must NEVER bind host $HOME: %+v", b)
		}
		if strings.HasPrefix(b.Guest, "/tmp") {
			t.Fatalf("agent bind must never target /tmp: %+v", b)
		}
		byGuest[b.Guest] = b
	}

	if b, ok := byGuest["/opt/fusebox/agents/claude"]; !ok || !samePath(b.Host, filepath.Join(fakeHome, ".local", "share", "claude")) {
		t.Fatalf("unexpected claude bind: %+v (all=%+v)", b, binds)
	}
	if b, ok := byGuest["/opt/fusebox/agents/cursor-agent"]; !ok || !samePath(b.Host, filepath.Join(fakeHome, ".local", "share", "cursor-agent")) {
		t.Fatalf("unexpected cursor-agent bind: %+v", b)
	}
	if b, ok := byGuest["/opt/fusebox/agents/codex"]; !ok || !samePath(b.Host, codexPkg) {
		t.Fatalf("unexpected codex bind: %+v", b)
	}
	if b, ok := byGuest["/opt/fusebox/agents/node"]; !ok || !samePath(b.Host, filepath.Join(fakeHome, ".nvm", "versions", "node", "v24.16.0")) {
		t.Fatalf("expected companion node runtime bind, got %+v (all=%+v)", b, binds)
	}

	if links["claude"] != "/opt/fusebox/agents/claude/versions/2.1.332" {
		t.Fatalf("unexpected claude link: %q", links["claude"])
	}
	if links["cursor-agent"] != "/opt/fusebox/agents/cursor-agent/versions/v1/cursor-agent" || links["agent"] != links["cursor-agent"] {
		t.Fatalf("unexpected cursor links: %+v", links)
	}
	if len(pathDirs) != 1 || pathDirs[0] != "/opt/fusebox/agents/node/bin" {
		t.Fatalf("expected companion node path dir, got %v", pathDirs)
	}

	// Stage links into a session-private home and verify existing entries are preserved.
	sessHome := t.TempDir()
	customWrap := filepath.Join(sessHome, ".local", "bin", "agent")
	if err := os.MkdirAll(filepath.Dir(customWrap), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(customWrap, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := StageHostAgentLinks(sessHome, links, nil); err != nil {
		t.Fatalf("StageHostAgentLinks: %v", err)
	}
	gotTarget, err := os.Readlink(filepath.Join(sessHome, ".local", "bin", "claude"))
	if err != nil || gotTarget != "/opt/fusebox/agents/claude/versions/2.1.332" {
		t.Fatalf("staged claude symlink=%q err=%v", gotTarget, err)
	}
	if info, err := os.Lstat(customWrap); err != nil || info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("existing wrapper in session .local/bin must not be overwritten: err=%v mode=%v", err, info.Mode())
	}
}

func TestValidateUserExtraBindsRejectsHostHomeAndLiveClaudeShare(t *testing.T) {
	fakeHome := t.TempDir()
	if err := ValidateUserExtraBinds([]BindMount{{Host: fakeHome, Guest: "/home/sandbox", ReadOnly: false}}, fakeHome); err == nil {
		t.Fatalf("expected binding host $HOME to be rejected")
	}
	if err := ValidateUserExtraBinds([]BindMount{{Host: filepath.Join(fakeHome, ".claude"), Guest: "/home/sandbox/.claude", ReadOnly: false}}, fakeHome); err == nil {
		t.Fatalf("expected live-binding host ~/.claude onto /home/sandbox/.claude to be rejected")
	}
	if err := ValidateUserExtraBinds([]BindMount{{Host: filepath.Join(fakeHome, ".local", "share", "claude"), Guest: "/opt/fusebox/agents/claude", ReadOnly: true}}, fakeHome); err != nil {
		t.Fatalf("expected narrow version dir bind to succeed, got %v", err)
	}
}

func TestResolveHostAgentBindsRejectsBroadExplicitHomeAndBadUsernsPerms(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission test")
	}
	fakeHome := t.TempDir()
	// Refuses explicit --agent-bind pointing to host $HOME.
	_, _, _, _, err := ResolveHostAgentBinds(HostAgentResolveOptions{
		AutoDiscover: false,
		HostHome:     fakeHome,
		Explicit:     []HostAgentBind{{Name: "claude", HostPath: fakeHome}},
	})
	if err == nil || !strings.Contains(err.Error(), "$HOME") {
		t.Fatalf("expected explicit $HOME bind rejection, got %v", err)
	}

	// Under private userns (other bits required), 0700 host agent directory fails with chmod hint.
	privDir := filepath.Join(fakeHome, ".local", "share", "claude", "versions")
	if err := os.MkdirAll(privDir, 0700); err != nil {
		t.Fatal(err)
	}
	privBin := filepath.Join(privDir, "2.1.332")
	if err := os.WriteFile(privBin, []byte("#!/bin/sh\n"), 0700); err != nil {
		t.Fatal(err)
	}
	_, _, _, _, err = ResolveHostAgentBinds(HostAgentResolveOptions{
		AutoDiscover: false,
		HostHome:     fakeHome,
		Explicit:     []HostAgentBind{{Name: "claude", HostPath: privBin}},
		DriverName:   "oci",
		OCIUserns:    "private",
	})
	if err == nil || !strings.Contains(err.Error(), "chmod -R a+rX") {
		t.Fatalf("expected userns permission error with chmod hint, got %v", err)
	}
}

func TestSyncClaudeGlobalDirStripsWindowsPowerShellFlag(t *testing.T) {
	src := t.TempDir()
	dst := filepath.Join(t.TempDir(), ".claude")
	raw := `{"env":{"ANTHROPIC_MODEL":"glm-5.4[1M]","CLAUDE_CODE_USE_POWERSHELL_TOOL":"1"}}`
	if err := os.WriteFile(filepath.Join(src, "settings.json"), []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	hashes, err := SyncClaudeGlobalDir(src, dst, nil)
	if err != nil {
		t.Fatalf("SyncClaudeGlobalDir: %v", err)
	}
	gotRaw, err := os.ReadFile(filepath.Join(dst, "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(gotRaw, &parsed); err != nil {
		t.Fatal(err)
	}
	env := parsed["env"].(map[string]any)
	if _, exists := env["CLAUDE_CODE_USE_POWERSHELL_TOOL"]; exists {
		t.Fatalf("expected CLAUDE_CODE_USE_POWERSHELL_TOOL to be stripped, got %v", env)
	}
	if env["ANTHROPIC_MODEL"] != "glm-5.4[1M]" {
		t.Fatalf("expected ANTHROPIC_MODEL preserved, got %v", env["ANTHROPIC_MODEL"])
	}
	// Re-syncing with returned baseline hashes must succeed cleanly without conflict.
	if _, err := SyncClaudeGlobalDir(src, dst, hashes); err != nil {
		t.Fatalf("idempotent re-sync failed: %v", err)
	}
}

func TestBuildOCIRunArgsIncludesExtraPathDirsAfterShims(t *testing.T) {
	args := BuildOCIRunArgs(SessionSpec{
		SessionID:      "path-test",
		FUSEMountDir:   "/tmp/mnt",
		GuestWorkspace: "/workspace",
		ExtraPathDirs:  []string{"/opt/fusebox/agents/node/bin"},
	}, "fusebox-path-test", "/tmp/seccomp.json", "/tmp/shims")

	joined := strings.Join(args, " ")
	want := "PATH=/opt/fusebox/shims:/home/sandbox/.local/bin:/opt/fusebox/agents/node/bin:/usr/local/bin:/usr/bin:/bin"
	if !strings.Contains(joined, want) {
		t.Fatalf("expected %q in OCI args, got: %s", want, joined)
	}
	if strings.Contains(joined, "--userns") {
		t.Fatalf("default docker args must omit --userns, got: %s", joined)
	}
}

func TestSelectDriverAutoPriorityOrder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX PATH executable lookup test")
	}
	makeFakeBin := func(dir, name string) {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
			t.Fatal(err)
		}
	}

	emptyDir := t.TempDir()
	t.Setenv("PATH", emptyDir)
	t.Setenv("HOME", emptyDir)
	t.Setenv("KIRI_SOCKET", "")
	drv, resolved, err := SelectDriverWithSocket("auto", "", "")
	if err != nil || drv.Name() != "namespace" || resolved != "namespace" {
		t.Fatalf("empty PATH: drv=%v resolved=%q err=%v", drv, resolved, err)
	}

	fcDir := t.TempDir()
	makeFakeBin(fcDir, "firecracker")
	t.Setenv("PATH", fcDir)
	drv, resolved, err = SelectDriverWithSocket("auto", "", "")
	if err != nil || drv.Name() != "namespace" || resolved != "namespace" {
		t.Fatalf("auto must not select firecracker: drv=%v resolved=%q err=%v", drv, resolved, err)
	}

	podmanDir := t.TempDir()
	makeFakeBin(podmanDir, "podman")
	t.Setenv("PATH", podmanDir)
	drv, resolved, err = SelectDriverWithSocket("auto", "", "")
	if err != nil || drv.Name() != "oci" || resolved != "podman" {
		t.Fatalf("podman only: drv=%v resolved=%q err=%v", drv, resolved, err)
	}

	kiriDir := t.TempDir()
	makeFakeBin(kiriDir, "kiri")
	t.Setenv("PATH", podmanDir+string(os.PathListSeparator)+kiriDir)
	drv, resolved, err = SelectDriverWithSocket("auto", "", "")
	if err != nil || drv.Name() != "oci" || resolved != "kiri" {
		t.Fatalf("kiri+podman: drv=%v resolved=%q err=%v", drv, resolved, err)
	}

	dockerDir := t.TempDir()
	makeFakeBin(dockerDir, "docker")
	t.Setenv("PATH", strings.Join([]string{podmanDir, kiriDir, dockerDir}, string(os.PathListSeparator)))
	drv, resolved, err = SelectDriverWithSocket("auto", "", "")
	if err != nil || drv.Name() != "oci" || resolved != "docker" {
		t.Fatalf("docker+kiri+podman: drv=%v resolved=%q err=%v", drv, resolved, err)
	}

	drv, resolved, err = SelectDriverWithSocket("namespace", "", "")
	if err != nil || drv.Name() != "namespace" || resolved != "namespace" {
		t.Fatalf("explicit namespace: drv=%v resolved=%q err=%v", drv, resolved, err)
	}
	drv, resolved, err = SelectDriverWithSocket("kiri", "", "")
	if err != nil || drv.Name() != "oci" || resolved != "kiri" {
		t.Fatalf("explicit kiri: drv=%v resolved=%q err=%v", drv, resolved, err)
	}
	drv, resolved, err = SelectDriverWithSocket("podman", "", "")
	if err != nil || drv.Name() != "oci" || resolved != "podman" {
		t.Fatalf("explicit podman: drv=%v resolved=%q err=%v", drv, resolved, err)
	}
	drv, resolved, err = SelectDriverWithSocket("firecracker", "", "")
	if err != nil || drv.Name() != "firecracker" || resolved != "firecracker" {
		t.Fatalf("explicit firecracker: drv=%v resolved=%q err=%v", drv, resolved, err)
	}
	drv, resolved, err = SelectDriverWithSocket("auto", "kiri", "")
	if err != nil || drv.Name() != "oci" || resolved != "kiri" {
		t.Fatalf("auto + ociRuntime kiri: drv=%v resolved=%q err=%v", drv, resolved, err)
	}
}
