//go:build linux

package bashproxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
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

func TestInteractiveCommandClassification(t *testing.T) {
	interactive := []string{
		"gdb ./a.out",
		"lldb -- ./a.out",
		"dlv debug ./cmd/app",
		"node inspect server.js",
		"node",
		"node -i",
		"python3",
		"python3 -i script.py",
		"python3 -m pdb script.py",
		"FOO=1 gdb -q ./app",
		"cd build && gdb ./app",
		"exec vim main.go",
		"bash",
		"bash -i",
		"bash --norc",
		"less README.md",
	}
	nonInteractive := []string{
		"make -j8",
		"python3 script.py",
		"python3 -c 'print(1)'",
		"python3 -m pytest",
		"node server.js",
		"node -e 'console.log(1)'",
		"node --inspect-brk=9229 app.js",
		"bash -c 'echo hi'",
		"bash script.sh",
		"git status",
		"go test ./...",
	}
	for _, c := range interactive {
		if !IsInteractiveCommand(simpleFields(c)) {
			t.Errorf("expected %q to be interactive", c)
		}
	}
	for _, c := range nonInteractive {
		if IsInteractiveCommand(simpleFields(c)) {
			t.Errorf("expected %q to be non-interactive", c)
		}
	}

	if args, forced := stripPTYFlags([]string{"--pty", "-c", "gdb"}); !forced || len(args) != 2 || args[0] != "-c" {
		t.Fatalf("stripPTYFlags: %v %v", args, forced)
	}
	if !envForcesPTY([]string{"FUSEBOX_FORCE_PTY=1"}) || envForcesPTY([]string{"FUSEBOX_FORCE_PTY=0"}) {
		t.Fatalf("envForcesPTY mismatch")
	}
	if !hasInteractiveShellFlag([]string{"-ic", "gdb"}) || hasInteractiveShellFlag([]string{"-c", "echo -i"}) {
		t.Fatalf("hasInteractiveShellFlag mismatch")
	}

	// Pipes (automation) never get a PTY unless forced, even for interactive tools.
	inv := newInvocation(false, strings.NewReader(""), &bytes.Buffer{})
	if inv.wantsPTY(simpleFields("gdb ./a.out"), true) {
		t.Fatalf("non-tty invocation must stay in pipe mode")
	}
	if !newInvocation(true, nil, nil).wantsPTY(simpleFields("make"), false) {
		t.Fatalf("forced invocation must use PTY")
	}
}

func startPTYControlStack(t *testing.T) (hostDir, mountDir, sockPath string) {
	t.Helper()
	hostDir = t.TempDir()
	mountDir = filepath.Join(t.TempDir(), "workspace")
	sockPath = filepath.Join(t.TempDir(), "ctrl.sock")

	mapper, err := pathmap.NewMapper(pathmap.Config{WorkspacePrefix: mountDir, HostRoot: hostDir, CaseSensitive: true})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := agent.New(agent.Config{ListenAddr: "127.0.0.1:0", AuthToken: "pty-tok", Mapper: mapper})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := ag.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ag.Close() })

	ctrl := fusefs.NewController(fusefs.ControllerConfig{
		ServerURL:      "ws://" + addr + protocol.TunnelPath,
		AuthToken:      "pty-tok",
		SessionID:      "pty-sess",
		WorkspaceMount: mountDir,
		ControlSock:    sockPath,
	})
	if err := ctrl.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ctrl.Close() })
	return hostDir, mountDir, sockPath
}

func TestProxyBashPTYModeAndResizeForwarding(t *testing.T) {
	if _, err := os.Stat("/dev/ptmx"); err != nil {
		t.Skip("no /dev/ptmx")
	}
	_, mountDir, sockPath := startPTYControlStack(t)
	runner := &Runner{ControlSock: sockPath, WorkspaceMount: mountDir, RealBash: "/bin/bash"}

	// 1. `proxy-bash --pty -c ...` runs on the host with a real TTY and the caller's TERM.
	var out, errBuf bytes.Buffer
	rc := runner.RunEntrypoint("proxy-bash", []string{"--pty", "-c", `test -t 0 && test -t 1 && echo IS_TTY; echo "TERM=$TERM"; exit 4`},
		mountDir, []string{"TERM=vt220", "PATH=/usr/bin:/bin"}, strings.NewReader(""), &out, &errBuf)
	if rc != 4 || !strings.Contains(out.String(), "IS_TTY") || !strings.Contains(out.String(), "TERM=vt220") {
		t.Fatalf("--pty run: rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}

	// Without --pty and with pipes, the same command stays in pipe mode (no TTY, stderr separate).
	out.Reset()
	errBuf.Reset()
	rc = runner.RunEntrypoint("bash", []string{"-c", `test -t 1 && echo IS_TTY || echo NO_TTY; echo err >&2`},
		mountDir, nil, strings.NewReader(""), &out, &errBuf)
	if rc != 0 || strings.TrimSpace(out.String()) != "NO_TTY" || strings.TrimSpace(errBuf.String()) != "err" {
		t.Fatalf("pipe mode regression: rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}

	// FUSEBOX_FORCE_PTY=1 in the environment also forces PTY mode.
	out.Reset()
	rc = runner.RunEntrypoint("bash", []string{"-c", `test -t 1 && echo FORCED_TTY`},
		mountDir, []string{"FUSEBOX_FORCE_PTY=1"}, strings.NewReader(""), &out, &errBuf)
	if rc != 0 || !strings.Contains(out.String(), "FORCED_TTY") {
		t.Fatalf("FUSEBOX_FORCE_PTY: rc=%d out=%q", rc, out.String())
	}

	// 2. In-band stdin + resize controls over the control socket reach the host PTY (SIGWINCH path).
	conn, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	enc := json.NewEncoder(conn)
	if err := enc.Encode(fusefs.ControlRequest{
		Op:      "exec_run",
		Command: `echo "S1=$(stty size)"; read a; echo "S2=$(stty size)"; read b; echo "S3=$(stty size) $b"`,
		Cwd:     "/",
		PTY:     &protocol.PTYOptions{Rows: 24, Cols: 80},
	}); err != nil {
		t.Fatal(err)
	}

	frames := make(chan fusefs.ControlStreamFrame, 256)
	go func() {
		sc := bufio.NewScanner(conn)
		for sc.Scan() {
			var f fusefs.ControlStreamFrame
			if json.Unmarshal(sc.Bytes(), &f) == nil {
				frames <- f
			}
		}
		close(frames)
	}()

	var execID string
	var acc strings.Builder
	waitFor := func(substr string) {
		t.Helper()
		deadline := time.After(10 * time.Second)
		for !strings.Contains(acc.String(), substr) {
			select {
			case f, ok := <-frames:
				if !ok {
					t.Fatalf("control stream closed waiting for %q; got %q", substr, acc.String())
				}
				switch f.Kind {
				case "started":
					execID = f.ExecID
					if !f.PTY {
						t.Fatalf("started frame reports pty=false")
					}
				case "stdout", "stderr":
					acc.Write(f.Data)
				case "exit":
					acc.WriteString(fmt.Sprintf("<exit %d>", f.ExitCode))
				case "error":
					t.Fatalf("control error: %s", f.Message)
				}
			case <-deadline:
				t.Fatalf("timed out waiting for %q; got %q", substr, acc.String())
			}
		}
	}

	waitFor("S1=24 80")
	if execID == "" {
		t.Fatalf("missing started frame with exec_id")
	}
	_ = enc.Encode(fusefs.ControlRequest{Op: "resize", Rows: 40, Cols: 120})
	time.Sleep(300 * time.Millisecond)
	_ = enc.Encode(fusefs.ControlRequest{Op: "stdin", Data: []byte("\r")})
	waitFor("S2=40 120")

	// Standalone exec_resize on a separate connection (e.g. from another SIGWINCH watcher).
	rconn, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = json.NewEncoder(rconn).Encode(fusefs.ControlRequest{Op: "exec_resize", ExecID: execID, Rows: 50, Cols: 160})
	var ack fusefs.ControlStreamFrame
	if err := json.NewDecoder(rconn).Decode(&ack); err != nil || ack.Kind != "ok" {
		t.Fatalf("exec_resize ack: %+v %v", ack, err)
	}
	rconn.Close()
	time.Sleep(300 * time.Millisecond)
	_ = enc.Encode(fusefs.ControlRequest{Op: "stdin", Data: []byte("typed\r")})
	waitFor("S3=50 160 typed")
	waitFor("<exit 0>")
}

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
