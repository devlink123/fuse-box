//go:build linux

package bashproxy

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/devlink123/fuse-box/internal/agent"
	"github.com/devlink123/fuse-box/internal/fusefs"
	"github.com/devlink123/fuse-box/internal/pathmap"
	"github.com/devlink123/fuse-box/internal/protocol"
)

func TestProxyBashPushDownSysVirtVPIDAndCacheInvalidation(t *testing.T) {
	hostDir := t.TempDir()
	mountDir := filepath.Join(t.TempDir(), "workspace")
	sockPath := filepath.Join(t.TempDir(), "ctrl.sock")

	mapper, err := pathmap.NewMapper(pathmap.Config{
		WorkspacePrefix: mountDir,
		HostRoot:        hostDir,
		CaseSensitive:   true,
	})
	if err != nil {
		t.Fatal(err)
	}

	ag, err := agent.New(agent.Config{
		ListenAddr: "127.0.0.1:0",
		AuthToken:  "pbash-tok",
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

	ctrl := fusefs.NewController(fusefs.ControllerConfig{
		ServerURL:      "ws://" + addr + protocol.TunnelPath,
		AuthToken:      "pbash-tok",
		SessionID:      "pbash-sess",
		WorkspaceMount: mountDir,
		ControlSock:    sockPath,
		ReportTimeout:  200 * time.Millisecond,
	})
	if err := ctrl.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()

	mnt, err := fusefs.MountFUSE(mountDir, ctrl, fusefs.MountOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer mnt.Unmount()

	runner := &Runner{
		ControlSock:    sockPath,
		WorkspaceMount: mountDir,
		RealBash:       "/bin/bash",
	}

	// 1. Probe missing file through FUSE so it enters Negative Cache.
	genPathGuest := filepath.Join(mountDir, "generated_by_build.txt")
	if _, err := os.Stat(genPathGuest); !os.IsNotExist(err) {
		t.Fatalf("expected initial ENOENT, got %v", err)
	}

	// 2. Run push-down command via proxy-bash that writes generated_by_build.txt directly on hostDir;
	// completion must automatically invalidate negative cache so immediate FUSE ReadFile succeeds!
	var out, errBuf bytes.Buffer
	rc := runner.RunEntrypoint("bash", []string{"-c", "printf 'built-artifact-ok' > generated_by_build.txt"}, mountDir, os.Environ(), strings.NewReader(""), &out, &errBuf)
	if rc != 0 {
		t.Fatalf("push-down build failed rc=%d stderr=%s", rc, errBuf.String())
	}
	data, err := os.ReadFile(genPathGuest)
	if err != nil || string(data) != "built-artifact-ok" {
		t.Fatalf("post-exec negative cache invalidation failed: data=%q err=%v", string(data), err)
	}

	// 3. System virtualization: uname -a, nproc, df -h, top rejection.
	out.Reset()
	errBuf.Reset()
	if rc := runner.RunEntrypoint("bash", []string{"-c", "uname -a"}, mountDir, nil, nil, &out, &errBuf); rc != 0 {
		t.Fatalf("uname -a rc=%d", rc)
	}
	if !strings.Contains(out.String(), "Linux ") || !strings.Contains(out.String(), "GNU/Linux") {
		t.Fatalf("unexpected uname -a output: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if rc := runner.RunEntrypoint("bash", []string{"-c", "top"}, mountDir, nil, nil, &out, &errBuf); rc == 0 {
		t.Fatalf("expected interactive top to be rejected")
	}

	// 4. Virtual PID isolation: launch background/long-running process in goroutine, inspect `ps aux`, then `kill -9 <vpid>`!
	longDone := make(chan int, 1)
	var longOut, longErr bytes.Buffer
	go func() {
		longDone <- runner.RunEntrypoint("bash", []string{"-c", "sleep 30"}, mountDir, nil, nil, &longOut, &longErr)
	}()

	// Wait until `ps aux` shows `sleep 30` with a virtual PID >= 1200.
	reSleep := regexp.MustCompile(`\s+(\d+)\s+.*sleep 30`)
	var vpid int
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var psOut, psErr bytes.Buffer
		runner.RunEntrypoint("ps", []string{"aux"}, mountDir, nil, nil, &psOut, &psErr)
		if m := reSleep.FindStringSubmatch(psOut.String()); len(m) == 2 {
			vpid, _ = strconv.Atoi(m[1])
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if vpid < 1200 {
		t.Fatalf("expected virtual PID >= 1200 in ps aux, got %d", vpid)
	}

	// Kill virtual PID -> must terminate host process tree and unblock longDone!
	var kOut, kErr bytes.Buffer
	if rc := runner.RunEntrypoint("bash", []string{"-c", fmt.Sprintf("kill -9 %d", vpid)}, mountDir, nil, nil, &kOut, &kErr); rc != 0 {
		t.Fatalf("kill %d failed: %s", vpid, kErr.String())
	}

	select {
	case <-longDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("killed vPID %d did not terminate remote process", vpid)
	}

	// 5. Combined and prefixed bash -c flags (`-ec`, `-euc`, `-o pipefail -c`).
	out.Reset()
	errBuf.Reset()
	if rc := runner.RunEntrypoint("bash", []string{"-ec", "printf 'ec-flag-ok' > ec_artifact.txt"}, mountDir, os.Environ(), strings.NewReader(""), &out, &errBuf); rc != 0 {
		t.Fatalf("bash -ec failed: rc=%d stderr=%s", rc, errBuf.String())
	}
	if b, rErr := os.ReadFile(filepath.Join(mountDir, "ec_artifact.txt")); rErr != nil || string(b) != "ec-flag-ok" {
		t.Fatalf("expected ec_artifact.txt written via bash -ec, got %q (%v)", string(b), rErr)
	}

	out.Reset()
	errBuf.Reset()
	if rc := runner.RunEntrypoint("bash", []string{"-ec", "false; printf 'SHOULD_NOT_APPEAR'"}, mountDir, os.Environ(), strings.NewReader(""), &out, &errBuf); rc == 0 || strings.Contains(out.String(), "SHOULD_NOT_APPEAR") {
		t.Fatalf("expected bash -ec errexit to abort before second statement: rc=%d out=%q", rc, out.String())
	}

	out.Reset()
	errBuf.Reset()
	if rc := runner.RunEntrypoint("bash", []string{"-o", "pipefail", "-euc", "printf 'pipefail-ok'"}, mountDir, os.Environ(), strings.NewReader(""), &out, &errBuf); rc != 0 || out.String() != "pipefail-ok" {
		t.Fatalf("bash -o pipefail -euc failed: rc=%d out=%q stderr=%q", rc, out.String(), errBuf.String())
	}
}
