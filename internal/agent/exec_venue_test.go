package agent

import (
	"context"
	"encoding/json"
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

func TestTranslateHostEnvAndSessionHomeIsolation(t *testing.T) {
	hostRoot := t.TempDir()
	mapper, err := pathmap.NewMapper(pathmap.DefaultHostConfig(hostRoot))
	if err != nil {
		t.Fatal(err)
	}
	pol := policy.NewEngine(policy.DefaultConfig(), nil)
	baseSessionDir := filepath.Join(t.TempDir(), "agent-sessions")

	ag, err := New(Config{
		ListenAddr:         "127.0.0.1:0",
		AuthToken:          "venue-tok",
		Mapper:             mapper,
		Policy:             pol,
		SessionHomeBaseDir: baseSessionDir,
		ExecVenue: &protocol.ExecVenueConfig{
			HostLocalPrefixes: []string{"/opt/Xilinx", `C:\Xilinx`},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	sess := ag.getOrCreateSession("sess-env-1", nil)
	translated := ag.translateHostEnv(map[string]string{
		"VIRTUAL_ENV":   "/workspace/.venv",
		"PYTHONPATH":    "/workspace/src:/home/sandbox/bad:/usr/lib/python3:/opt/Xilinx/py:rel/mod",
		"PIP_CACHE_DIR": "/home/sandbox/.cache/pip",
		"CI":            "1",
	})

	wantVenv := filepath.Join(mapper.HostRoot(), ".venv")
	if translated["VIRTUAL_ENV"] != wantVenv {
		t.Fatalf("VIRTUAL_ENV=%q, want %q", translated["VIRTUAL_ENV"], wantVenv)
	}
	if _, ok := translated["PIP_CACHE_DIR"]; ok {
		t.Fatalf("expected /home/sandbox PIP_CACHE_DIR to be dropped, got %q", translated["PIP_CACHE_DIR"])
	}
	pp := translated["PYTHONPATH"]
	if strings.Contains(pp, "/home/sandbox") || strings.Contains(pp, "/usr/lib/python3") {
		t.Fatalf("unexpected leaked guest path in PYTHONPATH: %q", pp)
	}
	if !strings.Contains(pp, filepath.Join(mapper.HostRoot(), "src")) {
		t.Fatalf("expected translated workspace src in PYTHONPATH: %q", pp)
	}
	if !strings.Contains(pp, filepath.FromSlash("/opt/Xilinx/py")) || !strings.Contains(pp, "rel/mod") {
		t.Fatalf("expected HostLocalPrefixes and relative segment in PYTHONPATH: %q", pp)
	}
	if runtime.GOOS == "windows" && !strings.Contains(pp, ";") {
		t.Fatalf("expected Windows ';' path separator in PYTHONPATH: %q", pp)
	}

	envList, err := ag.assembleExecEnv(sess, map[string]string{
		"VIRTUAL_ENV": "/workspace/.venv",
		"CI":          "1",
		"USERPROFILE": `C:\Users\Victim`,
		"HOME":        "/home/victim",
	})
	if err != nil {
		t.Fatal(err)
	}
	envMap := make(map[string]string, len(envList))
	for _, kv := range envList {
		if idx := strings.IndexByte(kv, '='); idx > 0 {
			envMap[strings.ToUpper(kv[:idx])] = kv[idx+1:]
		}
	}
	wantSessHome := filepath.Join(baseSessionDir, "sess-env-1", "home")
	if envMap["HOME"] != wantSessHome {
		t.Fatalf("HOME=%q, want isolated session home %q", envMap["HOME"], wantSessHome)
	}
	if runtime.GOOS == "windows" && envMap["USERPROFILE"] != wantSessHome {
		t.Fatalf("USERPROFILE=%q, want isolated session home %q", envMap["USERPROFILE"], wantSessHome)
	}
	if _, hasPipReq := envMap["PIP_REQUIRE_VIRTUALENV"]; hasPipReq {
		t.Fatalf("did not expect PIP_REQUIRE_VIRTUALENV when workspace VIRTUAL_ENV is set")
	}

	// Without VIRTUAL_ENV or workspace PIP_TARGET, PIP_REQUIRE_VIRTUALENV=1 must be set.
	envNoVenv, err := ag.assembleExecEnv(sess, map[string]string{"CI": "1"})
	if err != nil {
		t.Fatal(err)
	}
	foundPipReq := false
	for _, kv := range envNoVenv {
		if kv == "PIP_REQUIRE_VIRTUALENV=1" {
			foundPipReq = true
		}
	}
	if !foundPipReq {
		t.Fatalf("expected PIP_REQUIRE_VIRTUALENV=1 when no workspace venv is active")
	}

	// Closing session cleans up isolated session dir.
	ag.cleanupSession(sess)
	if _, err := os.Stat(filepath.Join(baseSessionDir, "sess-env-1")); !os.IsNotExist(err) {
		t.Fatalf("expected isolated session dir to be removed on cleanup, stat err=%v", err)
	}
}

func TestIsConfinedUnderHostRootSymlinkAndMissingLeaf(t *testing.T) {
	base := t.TempDir()
	realRoot := filepath.Join(base, "real")
	if err := os.MkdirAll(realRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	linkRoot := filepath.Join(base, "link")
	if err := os.Symlink(realRoot, linkRoot); err != nil {
		t.Skipf("symlink not available: %v", err)
	}

	missingVenv := filepath.Join(linkRoot, ".venv")
	if !isConfinedUnderHostRoot(missingVenv, linkRoot) {
		t.Fatalf("expected missing leaf under symlinked HostRoot to be confined: cand=%q root=%q", missingVenv, linkRoot)
	}
	outside := filepath.Join(base, "outside-venv")
	if isConfinedUnderHostRoot(outside, linkRoot) {
		t.Fatalf("did not expect path outside HostRoot to be confined: cand=%q root=%q", outside, linkRoot)
	}
	escaped := filepath.Join(linkRoot, "..", "outside-venv")
	if isConfinedUnderHostRoot(escaped, linkRoot) {
		t.Fatalf("did not expect .. escape to be confined: cand=%q root=%q", escaped, linkRoot)
	}
}

func TestTranslateGuestWorkspaceRefsBoundariesAndWindowsVenv(t *testing.T) {
	hostRoot := t.TempDir()
	mapper, err := pathmap.NewMapper(pathmap.DefaultHostConfig(hostRoot))
	if err != nil {
		t.Fatal(err)
	}
	ag, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		AuthToken:  "tr-tok",
		Mapper:     mapper,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	if runtime.GOOS == "windows" {
		scriptsDir := filepath.Join(mapper.HostRoot(), ".venv", "Scripts")
		if err := os.MkdirAll(scriptsDir, 0755); err != nil {
			t.Fatal(err)
		}
		winPy := filepath.Join(scriptsDir, "python.exe")
		if err := os.WriteFile(winPy, []byte{}, 0644); err != nil {
			t.Fatal(err)
		}
		_, gotArgv, err := ag.translateGuestWorkspaceRefs("", []string{
			"/workspace/.venv/bin/python3",
			"--out=/workspace/dist/app.exe",
			"/workspacefoo/bar",
			"/dev/null",
		})
		if err != nil {
			t.Fatal(err)
		}
		if gotArgv[0] != winPy {
			t.Fatalf("argv[0]=%q, want %q", gotArgv[0], winPy)
		}
		if gotArgv[1] != "--out="+filepath.Join(mapper.HostRoot(), "dist", "app.exe") {
			t.Fatalf("argv[1]=%q", gotArgv[1])
		}
		if gotArgv[2] != "/workspacefoo/bar" {
			t.Fatalf("boundary violated: argv[2]=%q", gotArgv[2])
		}
		if gotArgv[3] != "NUL" {
			t.Fatalf("expected /dev/null -> NUL on Windows, got %q", gotArgv[3])
		}

		if _, _, err := ag.translateGuestWorkspaceRefs("", []string{"cat", "/proc/cpuinfo"}); err == nil {
			t.Fatalf("expected /proc/cpuinfo on Windows to return ENOTSUP")
		} else if protocol.AsRPCError(err).Errno != protocol.ErrnoNOTSUP {
			t.Fatalf("expected ENOTSUP, got %v", err)
		}
	}

	cmdStr, gotArgv, err := ag.translateGuestWorkspaceRefs("cat /workspace/a.txt /workspacefoo/b.txt", []string{"cat", "/workspace/a.txt", "/workspacefoo/b.txt"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cmdStr, "/workspacefoo/b.txt") {
		t.Fatalf("command string boundary violated: %q", cmdStr)
	}
	if gotArgv[2] != "/workspacefoo/b.txt" {
		t.Fatalf("argv boundary violated: %q", gotArgv[2])
	}
}

func TestDaemonizedGrandchildDoesNotHangExecCompletion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell background sleep daemon test")
	}
	hostRoot := t.TempDir()
	mapper, err := pathmap.NewMapper(pathmap.DefaultHostConfig(hostRoot))
	if err != nil {
		t.Fatal(err)
	}
	ag, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		AuthToken:  "bg-tok",
		Mapper:     mapper,
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := ag.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	exitCh := make(chan protocol.ExecExitNotification, 1)
	client := transport.NewClient(transport.ClientConfig{
		URL:       "ws://" + addr + protocol.TunnelPath,
		AuthToken: "bg-tok",
		NotificationHandler: func(env *protocol.Envelope) {
			if env.Method == protocol.MethodExecExit {
				var ex protocol.ExecExitNotification
				if json.Unmarshal(env.Params, &ex) == nil {
					exitCh <- ex
				}
			}
		},
	})
	if err := client.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	var resp protocol.ExecStartResponse
	if err := client.Call(context.Background(), "bg-sess", "", protocol.MethodExecStart, protocol.ExecStartRequest{
		Command: "sleep 10 & echo root-done",
		Cwd:     "/",
		Shell:   "bash",
	}, &resp); err != nil {
		t.Fatalf("exec.start: %v", err)
	}

	select {
	case ex := <-exitCh:
		if ex.ExitCode != 0 {
			t.Fatalf("expected exit 0, got %d", ex.ExitCode)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("exec.exit hung waiting on daemonized child holding stdout/stderr fd")
	}
}
