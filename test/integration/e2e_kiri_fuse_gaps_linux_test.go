//go:build linux

package integration

import (
	"bytes"
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devlink123/fuse-box/internal/agent"
	"github.com/devlink123/fuse-box/internal/pathmap"
	"github.com/devlink123/fuse-box/internal/policy"
	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/devlink123/fuse-box/internal/sandbox"
)

// TestLiveKiriFUSESymlinkChmodStatx proves the three FUSE gaps found in live
// Kiri /workspace sessions: ln -s works (so python3 -m venv can create
// lib64/python links), chmod +x on an existing 0644 file persists and is
// executable inside the container, and FUSE_STATX no longer logs
// "Unimplemented opcode OPCODE-52".
func TestLiveKiriFUSESymlinkChmodStatx(t *testing.T) {
	requireKiriAndFUSE(t)

	tmp := t.TempDir()
	hostProjectDir := filepath.Join(tmp, "host_project")
	stateRootDir := filepath.Join(tmp, "sessions")
	if err := os.MkdirAll(hostProjectDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostProjectDir, "seed.txt"), []byte("seed\n"), 0644); err != nil {
		t.Fatal(err)
	}

	mapper, err := pathmap.NewMapper(pathmap.Config{
		WorkspacePrefix: "/workspace",
		HostRoot:        hostProjectDir,
		CaseSensitive:   true,
	})
	if err != nil {
		t.Fatal(err)
	}

	hostAgent, err := agent.New(agent.Config{
		ListenAddr:    "127.0.0.1:0",
		AuthToken:     "kiri-gaps-secret",
		DeviceID:      "kiri-gaps-host",
		Mapper:        mapper,
		Policy:        policy.NewEngine(policy.DefaultConfig(), nil),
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

	var fuseLogs bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&fuseLogs)
	defer log.SetOutput(prev)

	sess, err := sandbox.StartManagedSession(context.Background(), sandbox.OrchestratorConfig{
		DriverName:     "kiri",
		StateRootDir:   stateRootDir,
		SessionID:      "kiri-gaps-01",
		ServerURL:      "ws://" + agentAddr + protocol.TunnelPath,
		AuthToken:      "kiri-gaps-secret",
		GuestWorkspace: "/workspace",
		EnableSeccomp:  true,
		OCIImage:       "fusebox-kiri-agent:bookworm",
		OCISocket:      "/run/kiri/docker.sock",
		OCIUserns:      "host",
	})
	if err != nil {
		t.Fatalf("StartManagedSession(kiri): %v", err)
	}
	defer sess.Close()

	t.Run("symlink_create_and_follow", func(t *testing.T) {
		mustExec(t, sess.Instance, "/bin/sh", "-c", "mkdir -p /workspace/lib && printf 'from-lib\\n' > /workspace/lib/marker.txt && ln -s lib /workspace/lib64")
		out := mustExec(t, sess.Instance, "/bin/readlink", "/workspace/lib64")
		if strings.TrimSpace(out) != "lib" {
			t.Fatalf("readlink lib64: %q", out)
		}
		out = mustExec(t, sess.Instance, "/bin/cat", "/workspace/lib64/marker.txt")
		if !strings.Contains(out, "from-lib") {
			t.Fatalf("follow lib64/marker.txt: %q", out)
		}
		hostLink, err := os.Lstat(filepath.Join(hostProjectDir, "lib64"))
		if err != nil || hostLink.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("host lib64 not a symlink: %v %#v", err, hostLink)
		}
	})

	t.Run("chmod_plus_x_persists_and_executes", func(t *testing.T) {
		mustExec(t, sess.Instance, "/bin/sh", "-c", "printf '#!/bin/sh\\necho chmod-persist-ok\\n' > /workspace/runme && chmod 0644 /workspace/runme")
		hostPath := filepath.Join(hostProjectDir, "runme")
		info, err := os.Stat(hostPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0111 != 0 {
			t.Fatalf("expected 0644 before chmod +x, mode=%o", info.Mode().Perm())
		}
		mustExec(t, sess.Instance, "/bin/chmod", "+x", "/workspace/runme")
		info, err = os.Stat(hostPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0111 == 0 {
			t.Fatalf("chmod +x did not persist on host, mode=%o", info.Mode().Perm())
		}
		out := mustExec(t, sess.Instance, "/workspace/runme")
		if !strings.Contains(out, "chmod-persist-ok") {
			t.Fatalf("exec after chmod +x: %q", out)
		}
	})

	t.Run("python_venv_symlinks", func(t *testing.T) {
		// --without-pip still creates the lib64/python symlinks that previously
		// failed with ENOTSUP and blocked T1 venv setup.
		stdout, stderr, rc := execIn(t, sess.Instance, 60*time.Second, "/usr/bin/python3", "-m", "venv", "--without-pip", "/workspace/.venv")
		if rc != 0 {
			t.Fatalf("python3 -m venv failed rc=%d\nSTDOUT:\n%s\nSTDERR:\n%s", rc, stdout, stderr)
		}
		out := mustExec(t, sess.Instance, "/workspace/.venv/bin/python", "-c", "import sys; print('venv-ok', sys.executable)")
		if !strings.Contains(out, "venv-ok") {
			t.Fatalf("venv python: %q", out)
		}
	})

	t.Run("statx_no_unimplemented_opcode", func(t *testing.T) {
		// glibc stat(2) uses statx; also poke the mount explicitly.
		mustExec(t, sess.Instance, "/usr/bin/stat", "/workspace/seed.txt")
		mustExec(t, sess.Instance, "/usr/bin/python3", "-c", "import os; print(os.stat('/workspace/seed.txt').st_size)")
		logged := fuseLogs.String()
		if strings.Contains(logged, "Unimplemented opcode") || strings.Contains(logged, "OPCODE-52") {
			t.Fatalf("FUSE server logged unimplemented STATX during Kiri session:\n%s", logged)
		}
	})
}
