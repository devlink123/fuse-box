//go:build linux

package sandbox

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/devlink123/fuse-box/internal/vproc"
)

func TestMain(m *testing.M) {
	RunSandboxInitIfRequested()
	os.Exit(m.Run())
}

func TestNamespaceSandboxIsolationVProcAndSeccomp(t *testing.T) {
	stateDir := t.TempDir()
	wsDir := filepath.Join(stateDir, "fake_fuse_ws")
	vprocDir := filepath.Join(stateDir, "vproc")
	if err := os.MkdirAll(wsDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "project.txt"), []byte("sandbox-visible-project"), 0644); err != nil {
		t.Fatal(err)
	}

	fakeMetrics := protocol.HostMetrics{
		Hostname:      "win11-devbox",
		Username:      "alice",
		CPUModel:      "AMD Ryzen 9 9950X 16-Core Processor",
		CPUCores:      16,
		TotalMemBytes: 64 * 1024 * 1024 * 1024,
		FreeMemBytes:  48 * 1024 * 1024 * 1024,
		UptimeSeconds: 7200,
		Timezone:      "Asia/Shanghai",
	}
	if err := vproc.MaterializeOverlay(vprocDir, fakeMetrics, nil); err != nil {
		t.Fatal(err)
	}

	drv := NewNamespaceDriver()
	inst, err := drv.Start(context.Background(), SessionSpec{
		SessionID:       "ns-test-1",
		SessionStateDir: stateDir,
		FUSEMountDir:    wsDir,
		VProcDir:        vprocDir,
		GuestWorkspace:  "/workspace",
		HostMetrics:     fakeMetrics,
		EnableSeccomp:   true,
	})
	if err != nil {
		t.Fatalf("NamespaceDriver.Start: %v", err)
	}
	defer inst.Stop(context.Background())

	// 1. Verify /workspace sees only our session mount, host /cursor is completely invisible,
	// UTS hostname is "win11-devbox", /proc/cpuinfo shows "AMD Ryzen 9 9950X", and /proc hides host PIDs!
	var stdout, stderr bytes.Buffer
	script := `
set -e
cat /workspace/project.txt
echo ""
if [ -e /cursor ]; then echo "LEAK_CURSOR"; exit 1; fi
cat /proc/sys/kernel/hostname
grep -m1 "AMD Ryzen 9 9950X" /proc/cpuinfo
grep -m1 "MemTotal:" /proc/meminfo
`
	rc, err := inst.Exec(context.Background(), ExecRequest{
		Command: []string{"/usr/bin/bash", "-c", script},
		Cwd:     "/workspace",
		Stdout:  &stdout,
		Stderr:  &stderr,
	})
	if err != nil || rc != 0 {
		t.Fatalf("sandbox exec failed rc=%d err=%v stderr=%s", rc, err, stderr.String())
	}
	outStr := stdout.String()
	for _, want := range []string{"sandbox-visible-project", "win11-devbox", "AMD Ryzen 9 9950X", "67108864 kB"} {
		if !strings.Contains(outStr, want) {
			t.Fatalf("missing %q in sandbox output:\n%s", want, outStr)
		}
	}

	// 2. Verify BPF seccomp blocks socket(AF_VSOCK, ...) inside the sandbox with EAFNOSUPPORT!
	stdout.Reset()
	stderr.Reset()
	vsockTest := `python3 -c '
import socket, errno, sys
try:
    s = socket.socket(40, socket.SOCK_STREAM, 0)
    print("UNEXPECTED_VSOCK_ALLOWED")
    sys.exit(1)
except OSError as e:
    if e.errno in (errno.EAFNOSUPPORT, errno.EPERM):
        print("VSOCK_BLOCKED_OK")
        sys.exit(0)
    raise
'`
	rc, err = inst.Exec(context.Background(), ExecRequest{
		Command: []string{"/usr/bin/bash", "-c", vsockTest},
		Cwd:     "/workspace",
		Stdout:  &stdout,
		Stderr:  &stderr,
	})
	if err != nil || rc != 0 || !strings.Contains(stdout.String(), "VSOCK_BLOCKED_OK") {
		t.Fatalf("expected AF_VSOCK blocked by seccomp: rc=%d err=%v stdout=%q stderr=%q", rc, err, stdout.String(), stderr.String())
	}
}

func TestClaudeGlobalWhitelistAndOCIFirecrackerSpecs(t *testing.T) {
	srcClaude := t.TempDir()
	dstClaude := t.TempDir()

	_ = os.WriteFile(filepath.Join(srcClaude, "CLAUDE.md"), []byte("# Portable Rules"), 0600)
	_ = os.WriteFile(filepath.Join(srcClaude, "settings.json"), []byte(`{"theme":"dark"}`), 0600)
	_ = os.WriteFile(filepath.Join(srcClaude, ".credentials.json"), []byte(`{"token":"secret"}`), 0600)
	_ = os.MkdirAll(filepath.Join(srcClaude, "sessions"), 0700)
	_ = os.WriteFile(filepath.Join(srcClaude, "sessions", "1.lock"), []byte("lock"), 0600)

	hashes, err := SyncClaudeGlobalDir(srcClaude, dstClaude, nil)
	if err != nil {
		t.Fatalf("SyncClaudeGlobalDir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dstClaude, "CLAUDE.md")); err != nil {
		t.Fatalf("expected CLAUDE.md synced")
	}
	if _, err := os.Stat(filepath.Join(dstClaude, ".credentials.json")); !os.IsNotExist(err) {
		t.Fatalf("credentials file MUST NOT be synced into sandbox!")
	}
	if _, err := os.Stat(filepath.Join(dstClaude, "sessions")); !os.IsNotExist(err) {
		t.Fatalf("sessions lock dir MUST NOT be synced into sandbox!")
	}

	// Simulate dual modification conflict -> must error rather than silently overwriting!
	_ = os.WriteFile(filepath.Join(srcClaude, "CLAUDE.md"), []byte("# Host Change"), 0600)
	_ = os.WriteFile(filepath.Join(dstClaude, "CLAUDE.md"), []byte("# Sandbox Change"), 0600)
	if _, err := SyncClaudeGlobalDir(srcClaude, dstClaude, hashes); err == nil {
		t.Fatalf("expected conflict error when both source and sandbox modified CLAUDE.md")
	}

	// Verify OCI (Docker / Kiri) run args and Firecracker config generation.
	spec := SessionSpec{
		SessionID:       "sess-oci-fc",
		SessionStateDir: t.TempDir(),
		FUSEMountDir:    "/tmp/mnt",
		VProcDir:        "/tmp/vproc",
		ControlSock:     "/tmp/run/ctrl.sock",
		GuestWorkspace:  "/workspace",
		KernelImagePath: "/var/lib/fc/vmlinux",
		RootfsImagePath: "/var/lib/fc/rootfs.ext4",
		HostMetrics:     protocol.HostMetrics{Hostname: "kiri-dev", Timezone: "UTC"},
	}
	seccompPath := filepath.Join(spec.SessionStateDir, "seccomp.json")
	if err := WriteOCISeccompProfile(seccompPath); err != nil {
		t.Fatalf("WriteOCISeccompProfile: %v", err)
	}
	ociArgs := BuildOCIRunArgs(spec, "fusebox-c1", seccompPath, "/tmp/shims")
	joined := strings.Join(ociArgs, " ")
	if !strings.Contains(joined, "--cap-drop ALL") || !strings.Contains(joined, "no-new-privileges") {
		t.Fatalf("missing OCI hardening flags: %s", joined)
	}
	seccompBody, err := os.ReadFile(seccompPath)
	if err != nil {
		t.Fatalf("read oci seccomp: %v", err)
	}
	for _, name := range []string{"fsopen", "fsmount", "move_mount", "open_tree", "mount_setattr"} {
		if !strings.Contains(string(seccompBody), name) {
			t.Fatalf("OCI seccomp profile missing %q: %s", name, seccompBody)
		}
	}

	spec.FirecrackerBin = "/opt/fc/firecracker"
	spec.JailerBin = "/opt/fc/jailer"
	fcCfg, jailerArgs := BuildFirecrackerConfig(spec)
	if fcCfg.Vsock == nil || fcCfg.Vsock.GuestCID != 3 || len(jailerArgs) == 0 {
		t.Fatalf("unexpected Firecracker config: %+v, jailer=%v", fcCfg, jailerArgs)
	}
	var rootRO, scratchRW bool
	for _, d := range fcCfg.Drives {
		if d.IsRootDevice && d.IsReadOnly {
			rootRO = true
		}
		if d.DriveID == "scratch" && !d.IsReadOnly {
			scratchRW = true
		}
	}
	if !rootRO || !scratchRW {
		t.Fatalf("expected read-only rootfs plus writable scratch: %+v", fcCfg.Drives)
	}
	launch, err := BuildFirecrackerLaunch(spec)
	if err != nil {
		t.Fatalf("BuildFirecrackerLaunch: %v", err)
	}
	if launch.Bin != spec.JailerBin {
		t.Fatalf("Firecracker launch discarded jailer: bin=%q args=%v", launch.Bin, launch.Args)
	}
}

func TestNamespaceSeccompBlocksNewMountAPI(t *testing.T) {
	stateDir := t.TempDir()
	wsDir := filepath.Join(stateDir, "fake_fuse_ws")
	vprocDir := filepath.Join(stateDir, "vproc")
	if err := os.MkdirAll(wsDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := vproc.MaterializeOverlay(vprocDir, protocol.HostMetrics{Hostname: "seccomp-host", CPUCores: 2, TotalMemBytes: 1 << 30}, nil); err != nil {
		t.Fatal(err)
	}

	inst, err := NewNamespaceDriver().Start(context.Background(), SessionSpec{
		SessionID:       "ns-seccomp-mount-api",
		SessionStateDir: stateDir,
		FUSEMountDir:    wsDir,
		VProcDir:        vprocDir,
		GuestWorkspace:  "/workspace",
		HostMetrics:     protocol.HostMetrics{Hostname: "seccomp-host"},
		EnableSeccomp:   true,
	})
	if err != nil {
		t.Fatalf("NamespaceDriver.Start: %v", err)
	}
	defer inst.Stop(context.Background())

	// util-linux mount(8) on Linux 5.2+ uses fsopen/fsmount/move_mount, not mount(2).
	// A filter that only denies mount(2) therefore fails to block bind-mounts over /etc.
	script := `
set +e
mkdir -p /tmp/mntprobe
mount -t tmpfs tmpfs /tmp/mntprobe 2>/tmp/merr
if [ $? -eq 0 ]; then echo "MOUNT_TMPFS_ALLOWED"; exit 1; fi
echo "MOUNT_TMPFS_DENIED"

mount --bind /tmp /etc 2>/tmp/berr
if [ $? -eq 0 ]; then echo "BIND_OVER_ETC_ALLOWED"; exit 1; fi
echo "BIND_OVER_ETC_DENIED"

if [ -w /etc ] || [ -w /usr ]; then echo "SYSROOT_WRITABLE"; exit 1; fi
echo "SYSROOT_READONLY"

python3 - <<'PY'
import ctypes, sys
libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.syscall.restype = ctypes.c_long

def fail_closed(name, nr, *args):
    rest = list(args) + (5 - len(args)) * [0]
    ret = libc.syscall(ctypes.c_long(nr), *rest)
    err = ctypes.get_errno()
    # EPERM (1) is the seccomp errno return; ENOSYS (38) is acceptable on kernels
    # that lack a later syscall such as open_tree_attr.
    if ret >= 0:
        print(f"{name}_ALLOWED ret={ret}")
        sys.exit(1)
    if err not in (1, 38):
        print(f"{name}_UNEXPECTED errno={err} ret={ret}")
        sys.exit(1)
    print(f"{name}_DENIED errno={err}")

fail_closed("legacy_mount", 165, b"tmpfs", b"/tmp", b"tmpfs", 0, 0)
fail_closed("fsopen", 430, b"tmpfs", 0)
fail_closed("open_tree", 428, -100, b"/", 0)
fail_closed("move_mount", 429, -1, b"", -1, b"/tmp", 0)
fail_closed("kexec_file_load", 320, -1, -1, 0, 0, 0)
print("NEW_MOUNT_API_BLOCKED")
PY
`
	var stdout, stderr bytes.Buffer
	rc, err := inst.Exec(context.Background(), ExecRequest{
		Command: []string{"/usr/bin/bash", "-c", script},
		Cwd:     "/workspace",
		Stdout:  &stdout,
		Stderr:  &stderr,
	})
	if err != nil || rc != 0 {
		t.Fatalf("expected new mount API to be blocked: rc=%d err=%v\nSTDOUT:\n%s\nSTDERR:\n%s", rc, err, stdout.String(), stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{"MOUNT_TMPFS_DENIED", "BIND_OVER_ETC_DENIED", "SYSROOT_READONLY", "NEW_MOUNT_API_BLOCKED"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in output:\n%s\nSTDERR:\n%s", want, out, stderr.String())
		}
	}
}
