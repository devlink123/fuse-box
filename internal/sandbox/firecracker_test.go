package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/devlink123/fuse-box/internal/protocol"
)

func testFirecrackerSpec(t *testing.T) SessionSpec {
	t.Helper()
	return SessionSpec{
		SessionID:       "sess-fc-test",
		SessionStateDir: t.TempDir(),
		GuestWorkspace:  "/workspace",
		KernelImagePath: "/var/lib/fc/vmlinux",
		RootfsImagePath: "/var/lib/fc/rootfs.ext4",
		FirecrackerBin:  "/opt/fc/firecracker",
		JailerBin:       "/opt/fc/jailer",
		HostMetrics:     protocol.HostMetrics{Hostname: "fc-dev"},
	}
}

func TestFirecrackerLaunchUsesJailerArgv(t *testing.T) {
	spec := testFirecrackerSpec(t)
	launch, err := BuildFirecrackerLaunch(spec)
	if err != nil {
		t.Fatalf("BuildFirecrackerLaunch: %v", err)
	}
	if launch.Bin != spec.JailerBin {
		t.Fatalf("launch binary %q is not jailer %q — Start would discard jailer argv", launch.Bin, spec.JailerBin)
	}
	if launch.Bin == spec.FirecrackerBin {
		t.Fatal("Start must not launch firecracker directly")
	}

	sep := -1
	for i, a := range launch.Args {
		if a == "--" {
			sep = i
			break
		}
	}
	if sep < 0 {
		t.Fatalf("jailer argv missing -- separator: %v", launch.Args)
	}
	before := strings.Join(launch.Args[:sep], " ")
	after := strings.Join(launch.Args[sep+1:], " ")
	for _, want := range []string{"--id " + spec.SessionID, "--exec-file " + spec.FirecrackerBin, "--chroot-base-dir"} {
		if !strings.Contains(before, want) {
			t.Fatalf("jailer flags missing %q before --: %s", want, before)
		}
	}
	if strings.Contains(before, "--api-sock") || strings.Contains(before, "--config-file") {
		t.Fatalf("firecracker flags leaked into jailer args: %s", before)
	}
	if !strings.Contains(after, "--api-sock") || !strings.Contains(after, "--config-file") {
		t.Fatalf("firecracker flags missing after --: %s", after)
	}
	if !strings.HasPrefix(launch.APISock, launch.JailRoot) || !strings.HasPrefix(launch.VsockUDS, launch.JailRoot) {
		t.Fatalf("host sockets must live in jail root: api=%s vsock=%s root=%s", launch.APISock, launch.VsockUDS, launch.JailRoot)
	}
}

func TestFirecrackerRootfsDriveIsReadOnlyWithScratch(t *testing.T) {
	spec := testFirecrackerSpec(t)
	cfg, _ := BuildFirecrackerConfig(spec)
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"is_read_only":true`)) {
		t.Fatalf("serialized config has no read-only drive: %s", raw)
	}

	var root, scratch *FCDrive
	for i := range cfg.Drives {
		d := &cfg.Drives[i]
		switch {
		case d.IsRootDevice || d.DriveID == "rootfs":
			root = d
		case d.DriveID == "scratch":
			scratch = d
		}
	}
	if root == nil {
		t.Fatalf("missing rootfs drive: %+v", cfg.Drives)
	}
	if !root.IsReadOnly {
		t.Fatal("rootfs drive must be read-only")
	}
	if !root.IsRootDevice {
		t.Fatal("rootfs drive must be the root device")
	}
	if scratch == nil {
		t.Fatal("missing writable scratch drive")
	}
	if scratch.IsReadOnly {
		t.Fatal("scratch drive must be writable")
	}
	if scratch.IsRootDevice {
		t.Fatal("scratch drive must not be the root device")
	}

	launch, err := BuildFirecrackerLaunch(spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(launch.JailRoot, 0755); err != nil {
		t.Fatal(err)
	}
	body, err := json.MarshalIndent(launch.Config, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(launch.ConfigPath, body, 0600); err != nil {
		t.Fatal(err)
	}
	onDisk, err := os.ReadFile(launch.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	var diskCfg FirecrackerVMConfig
	if err := json.Unmarshal(onDisk, &diskCfg); err != nil {
		t.Fatal(err)
	}
	if len(diskCfg.Drives) < 2 || !diskCfg.Drives[0].IsReadOnly || diskCfg.Drives[1].IsReadOnly {
		t.Fatalf("written firecracker-config.json left rootfs writable or omitted scratch: %s", onDisk)
	}
}

func TestFirecrackerExecCapturesStdoutStderr(t *testing.T) {
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "fc.vsock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	errCh := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		line, err := br.ReadString('\n')
		if err != nil {
			errCh <- err
			return
		}
		if !strings.HasPrefix(line, "CONNECT 5000") {
			errCh <- fmt.Errorf("expected CONNECT 5000, got %q", line)
			return
		}
		if _, err := fmt.Fprintf(conn, "OK 1073741824\n"); err != nil {
			errCh <- err
			return
		}
		var req firecrackerExecRequest
		if err := json.NewDecoder(br).Decode(&req); err != nil {
			errCh <- err
			return
		}
		if got := strings.Join(req.Command, " "); got != "echo hello" {
			errCh <- fmt.Errorf("guest command %q", got)
			return
		}
		errCh <- json.NewEncoder(conn).Encode(firecrackerExecResponse{
			ExitCode: 0,
			Stdout:   "hello from guest stdout\n",
			Stderr:   "warn from guest stderr\n",
		})
	}()

	inst := &firecrackerInstance{id: "exec-out", vsock: sockPath}
	var stdout, stderr bytes.Buffer
	rc, err := inst.Exec(context.Background(), ExecRequest{
		Command: []string{"echo", "hello"},
		Cwd:     "/workspace",
		Stdout:  &stdout,
		Stderr:  &stderr,
	})
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if rc != 0 {
		t.Fatalf("exit %d", rc)
	}
	if stdout.String() != "hello from guest stdout\n" {
		t.Fatalf("stdout dropped: %q", stdout.String())
	}
	if stderr.String() != "warn from guest stderr\n" {
		t.Fatalf("stderr dropped: %q", stderr.String())
	}
	if err := <-errCh; err != nil {
		t.Fatalf("mock guest: %v", err)
	}
}

func TestFirecrackerGuestCommandReturnsOutput(t *testing.T) {
	echo, err := exec.LookPath("echo")
	if err != nil {
		t.Skip("echo not in PATH")
	}
	resp := runFirecrackerGuestCommand(firecrackerExecRequest{
		Command: []string{echo, "guest-stdout-ok"},
	})
	if resp.ExitCode != 0 {
		t.Fatalf("exit %d stderr=%q", resp.ExitCode, resp.Stderr)
	}
	if !strings.Contains(resp.Stdout, "guest-stdout-ok") {
		t.Fatalf("guest handler dropped stdout: %q", resp.Stdout)
	}
}
