//go:build linux

package integration

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/devlink123/fuse-box/internal/agent"
	"github.com/devlink123/fuse-box/internal/pathmap"
	"github.com/devlink123/fuse-box/internal/policy"
	"github.com/devlink123/fuse-box/internal/protocol"
)

// TestLiveKiriCLIBindAndOCIUser starts a real Kiri session via the
// fusebox-sandbox CLI with --oci-user and --bind, proving a host binary is
// executable inside the container as the requested user.
func TestLiveKiriCLIBindAndOCIUser(t *testing.T) {
	requireKiriAndFUSE(t)

	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	cliBin := filepath.Join(tmp, "fusebox-sandbox")
	build := exec.Command("go", "build", "-o", cliBin, "./cmd/fusebox-sandbox")
	build.Dir = repoRoot
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, bErr := build.CombinedOutput(); bErr != nil {
		t.Fatalf("build fusebox-sandbox: %v\n%s", bErr, out)
	}

	hostProject := filepath.Join(tmp, "host_project")
	if err := os.MkdirAll(hostProject, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostProject, "seed.txt"), []byte("seed\n"), 0644); err != nil {
		t.Fatal(err)
	}

	hostBinDir := filepath.Join(tmp, "host-bin")
	if err := os.MkdirAll(hostBinDir, 0755); err != nil {
		t.Fatal(err)
	}
	hostTool := filepath.Join(hostBinDir, "fuse-bind-hello")
	if err := os.WriteFile(hostTool, []byte("#!/bin/sh\necho bind-ok\n"), 0755); err != nil {
		t.Fatal(err)
	}

	mapper, err := pathmap.NewMapper(pathmap.Config{
		WorkspacePrefix: "/workspace",
		HostRoot:        hostProject,
		CaseSensitive:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	hostAgent, err := agent.New(agent.Config{
		ListenAddr:    "127.0.0.1:0",
		AuthToken:     "kiri-cli-bind-secret",
		DeviceID:      "kiri-cli-bind-host",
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

	cmd := exec.Command(cliBin,
		"-driver", "kiri",
		"-server", "ws://"+agentAddr+protocol.TunnelPath,
		"-token", "kiri-cli-bind-secret",
		"-session", "kiri-cli-bind-01",
		"-state-dir", filepath.Join(tmp, "sessions"),
		"-oci-image", "fusebox-kiri-agent:bookworm",
		"-oci-socket", "/run/kiri/docker.sock",
		"-oci-userns", "host",
		"-oci-user", "1000:1000",
		"-bind", hostTool+":/usr/local/bin/fuse-bind-hello:ro",
		"/bin/sh", "-c", "id -u; id -g; /usr/local/bin/fuse-bind-hello",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("fusebox-sandbox: %v\n%s", err, out)
	}
	got := string(out)
	if !strings.Contains(got, "bind-ok") {
		t.Fatalf("bound host binary did not run in the container:\n%s", got)
	}
	// "1000\n1000\nbind-ok" from id -u / id -g / hello. Allow surrounding logs.
	if !strings.Contains(got, "1000") {
		t.Fatalf("expected --oci-user 1000:1000 to be visible via id:\n%s", got)
	}
}
