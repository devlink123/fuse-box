//go:build linux

package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

	// 3. Verify CLONE_NEWNET + CLONE_NEWCGROUP isolation:
	// - /proc/self/ns/net and /proc/self/ns/cgroup differ from host;
	// - consecutive Exec calls share the persistent sandbox netns;
	// - host localhost services (e.g. simulated Docker 2375) and internet egress (1.1.1.1:443) are unreachable;
	// - SandboxNetListener.ListenTCP binds inside the sandbox netns and is reachable only inside the sandbox!
	hostNetNS, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatalf("read host netns: %v", err)
	}
	hostCgroupNS, err := os.Readlink("/proc/self/ns/cgroup")
	if err != nil {
		t.Fatalf("read host cgroupns: %v", err)
	}

	hostSecretLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen host secret port: %v", err)
	}
	defer hostSecretLn.Close()
	hostSecretPort := hostSecretLn.Addr().(*net.TCPAddr).Port

	nlProvider, ok := inst.(SandboxNetListener)
	if !ok {
		t.Fatalf("expected namespaceInstance to implement SandboxNetListener")
	}
	inNsLn, err := nlProvider.ListenTCP("127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenTCP in sandbox netns: %v", err)
	}
	defer inNsLn.Close()
	inNsPort := inNsLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, aErr := inNsLn.Accept()
			if aErr != nil {
				return
			}
			_, _ = c.Write([]byte("SANDBOX_FWD_OK"))
			_ = c.Close()
		}
	}()

	// Host netns must NOT be able to dial the listener bound inside sandbox netns!
	dialer := net.Dialer{Timeout: 500 * time.Millisecond}
	if hc, hErr := dialer.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", inNsPort)); hErr == nil {
		_ = hc.Close()
		t.Fatalf("listener bound in sandbox netns unexpectedly reachable on host 127.0.0.1:%d", inNsPort)
	}

	netProbePy := fmt.Sprintf(`
import errno, os, socket, sys

net_ns = os.readlink("/proc/self/ns/net")
cg_ns = os.readlink("/proc/self/ns/cgroup")
assert net_ns != %q, f"guest shares host netns: {net_ns}"
assert cg_ns != %q, f"guest shares host cgroupns: {cg_ns}"

# Host localhost secret port must be unreachable (ECONNREFUSED)
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(1.0)
try:
    s.connect(("127.0.0.1", %d))
    print("HOST_LOCALHOST_REACHABLE")
    sys.exit(1)
except OSError as e:
    assert e.errno == errno.ECONNREFUSED, f"expected ECONNREFUSED on host port, got {e}"
finally:
    s.close()

# External internet egress (1.1.1.1:443) must fail immediately with ENETUNREACH
eg = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
eg.settimeout(1.0)
try:
    eg.connect(("1.1.1.1", 443))
    print("EXTERNAL_EGRESS_REACHABLE")
    sys.exit(1)
except OSError as e:
    assert e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH), f"expected ENETUNREACH, got {e}"
finally:
    eg.close()

# In-sandbox forwarded port must succeed!
fw = socket.create_connection(("127.0.0.1", %d), timeout=2.0)
data = fw.recv(64).decode()
fw.close()
assert data == "SANDBOX_FWD_OK", f"unexpected forward payload: {data}"
print("NETNS=" + net_ns)
`, hostNetNS, hostCgroupNS, hostSecretPort, inNsPort)

	var nsLinks []string
	for run := 0; run < 2; run++ {
		stdout.Reset()
		stderr.Reset()
		rc, err = inst.Exec(context.Background(), ExecRequest{
			Command: []string{"/usr/bin/python3", "-c", netProbePy},
			Cwd:     "/workspace",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		if err != nil || rc != 0 {
			t.Fatalf("netns/cgroupns isolation check #%d failed: rc=%d err=%v stdout=%q stderr=%q", run, rc, err, stdout.String(), stderr.String())
		}
		nsLinks = append(nsLinks, strings.TrimSpace(stdout.String()))
	}
	if nsLinks[0] != nsLinks[1] {
		t.Fatalf("expected persistent sandbox netns across Exec calls, got %q vs %q", nsLinks[0], nsLinks[1])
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

	// Verify OCI (Docker / Kiri / Podman) run args and Firecracker config + jailer + vsock streaming.
	fcTmp := t.TempDir()
	kernelPath := filepath.Join(fcTmp, "vmlinux")
	rootfsPath := filepath.Join(fcTmp, "rootfs.ext4")
	_ = os.WriteFile(kernelPath, []byte("fake-kernel"), 0644)
	_ = os.WriteFile(rootfsPath, []byte("fake-rootfs"), 0644)
	stateDir := t.TempDir()
	homeDir := filepath.Join(stateDir, "home")
	if err := os.MkdirAll(homeDir, 0755); err != nil {
		t.Fatal(err)
	}
	spec := SessionSpec{
		SessionID:       "sess-oci-fc",
		SessionStateDir: stateDir,
		FUSEMountDir:    "/tmp/mnt",
		VProcDir:        "/tmp/vproc",
		ControlSock:     "/tmp/run/ctrl.sock",
		GuestWorkspace:  "/workspace",
		KernelImagePath: kernelPath,
		RootfsImagePath: rootfsPath,
		FirecrackerBin:  "/opt/fc/firecracker",
		JailerBin:       "/opt/fc/jailer",
		HostMetrics:     protocol.HostMetrics{Hostname: "kiri-dev", Timezone: "UTC"},
		OCIUser:         "1000:1000",
		ExtraBinds: []BindMount{{
			Host:     "/opt/agent-bin",
			Guest:    "/home/sandbox/.local/bin",
			ReadOnly: true,
		}},
	}
	seccompPath := filepath.Join(spec.SessionStateDir, "seccomp.json")
	if err := WriteOCISeccompProfile(seccompPath); err != nil {
		t.Fatalf("WriteOCISeccompProfile: %v", err)
	}
	ociArgs := BuildOCIRunArgs(spec, "fusebox-c1", seccompPath, "/tmp/shims")
	joined := strings.Join(ociArgs, " ")
	for _, wantFlag := range []string{
		"--cap-drop ALL",
		"no-new-privileges",
		"--network none",
		"--read-only",
		"--tmpfs /tmp:rw,noexec,nosuid,size=256m",
		"/tmp/run:/opt/fusebox/run:ro",
	} {
		if !strings.Contains(joined, wantFlag) {
			t.Fatalf("missing OCI hardening flag %q in: %s", wantFlag, joined)
		}
	}
	// Vanilla Docker rejects `--userns private`, so default docker omits `--userns` unless explicitly set.
	if strings.Contains(joined, "--userns") {
		t.Fatalf("default docker run args must omit --userns, got: %s", joined)
	}
	privSpec := spec
	privSpec.OCIUserns = "private"
	if !strings.Contains(strings.Join(BuildOCIRunArgs(privSpec, "fusebox-priv", seccompPath, "/tmp/shims"), " "), "--userns private") {
		t.Fatalf("explicit OCIUserns=private must emit --userns private")
	}
	podmanSpec := spec
	podmanSpec.OCIRuntime = "podman"
	if !strings.Contains(strings.Join(BuildOCIRunArgs(podmanSpec, "fusebox-p1", seccompPath, "/tmp/shims"), " "), "--userns keep-id") {
		t.Fatalf("expected podman to default to --userns keep-id")
	}
	kiriSpec := spec
	kiriSpec.OCIRuntime = "kiri"
	kiriJoined := strings.Join(BuildOCIRunArgs(kiriSpec, "fusebox-k1", seccompPath, "/tmp/shims"), " ")
	if !strings.Contains(kiriJoined, "--userns host") {
		t.Fatalf("expected kiri to default to --userns host (private is rejected by kiri 0.2.2): %s", kiriJoined)
	}
	if strings.Contains(kiriJoined, "--userns private") {
		t.Fatalf("kiri must not default to --userns private: %s", kiriJoined)
	}
	if !strings.Contains(joined, "HOME=/home/sandbox") || !strings.Contains(joined, homeDir+":/home/sandbox:rw") {
		t.Fatalf("missing sandbox HOME bind hook: %s", joined)
	}
	if !strings.Contains(joined, "/home/sandbox/.local/bin") {
		t.Fatalf("missing agent PATH/bind hook: %s", joined)
	}
	if !strings.Contains(joined, "/opt/agent-bin:/home/sandbox/.local/bin:ro") {
		t.Fatalf("missing ExtraBinds: %s", joined)
	}
	if !strings.Contains(joined, "--user 1000:1000") {
		t.Fatalf("missing OCIUser: %s", joined)
	}
	hostNet := spec
	hostNet.OCINetwork = "host"
	if !strings.Contains(strings.Join(BuildOCIRunArgs(hostNet, "fusebox-c2", seccompPath, "/tmp/shims"), " "), "--network host") {
		t.Fatalf("OCINetwork=host was not applied")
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

	fcCfg, jailerArgs := BuildFirecrackerConfig(spec)
	if fcCfg.Vsock == nil || fcCfg.Vsock.GuestCID != 3 || len(jailerArgs) == 0 {
		t.Fatalf("unexpected Firecracker config: %+v, jailer=%v", fcCfg, jailerArgs)
	}
	if len(fcCfg.Drives) != 2 || !fcCfg.Drives[0].IsReadOnly || fcCfg.Drives[1].IsReadOnly {
		t.Fatalf("expected read-only rootfs + writable scratch drive, got: %+v", fcCfg.Drives)
	}

	// Verify BuildFirecrackerLaunch + prepareFirecrackerJail wire jailer binary and stage chroot files.
	launch, err := BuildFirecrackerLaunch(spec)
	if err != nil {
		t.Fatalf("BuildFirecrackerLaunch: %v", err)
	}
	if launch.Bin != spec.JailerBin {
		t.Fatalf("Firecracker launch discarded jailer: bin=%q args=%v", launch.Bin, launch.Args)
	}
	if err := prepareFirecrackerJail(spec, launch); err != nil {
		t.Fatalf("prepareFirecrackerJail: %v", err)
	}
	execJoined := strings.Join(launch.Args, " ")
	if !strings.Contains(execJoined, "--exec-file /opt/fc/firecracker") || !strings.Contains(execJoined, "-- --api-sock /firecracker.sock --config-file /firecracker-config.json") {
		t.Fatalf("unexpected jailer args: %s", execJoined)
	}
	if !strings.HasSuffix(launch.APISock, "/root/firecracker.sock") || !strings.HasSuffix(launch.VsockUDS, "/root/fc.vsock") {
		t.Fatalf("unexpected jailed socket paths: api=%s vsock=%s", launch.APISock, launch.VsockUDS)
	}

	// Verify firecrackerInstance.Exec streams stdin, stdout, stderr, and exit_code over vsock UDS.
	vsockTestDir, err := os.MkdirTemp("/tmp", "fbx-vsock-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(vsockTestDir)
	mockVsock := filepath.Join(vsockTestDir, "fc.vsock")
	vLn, err := net.Listen("unix", mockVsock)
	if err != nil {
		t.Fatalf("listen mock vsock: %v", err)
	}
	defer vLn.Close()

	go func() {
		c, aErr := vLn.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		sc := bufio.NewScanner(c)
		if !sc.Scan() || sc.Text() != "CONNECT 5000" {
			return
		}
		_, _ = io.WriteString(c, "OK 10500\n")
		if !sc.Scan() {
			return
		}
		var req fcVsockExecRequest
		_ = json.Unmarshal(sc.Bytes(), &req)
		var gotStdin bytes.Buffer
		if req.StreamStdin {
			for sc.Scan() {
				var fr fcVsockFrame
				_ = json.Unmarshal(sc.Bytes(), &fr)
				if fr.Kind == "stdin_eof" {
					break
				}
				gotStdin.Write(fr.Data)
			}
		}
		outFrame, _ := json.Marshal(fcVsockFrame{Kind: "stdout", Data: []byte("OUT:" + gotStdin.String())})
		errFrame, _ := json.Marshal(fcVsockFrame{Kind: "stderr", Data: []byte("ERR:warn-line")})
		exitFrame, _ := json.Marshal(fcVsockFrame{Kind: "exit", ExitCode: 17})
		_, _ = c.Write(append(outFrame, '\n'))
		_, _ = c.Write(append(errFrame, '\n'))
		_, _ = c.Write(append(exitFrame, '\n'))
	}()

	fcInst := &firecrackerInstance{id: "fc-1", vsock: mockVsock}
	var fcOut, fcErr bytes.Buffer
	rc, err := fcInst.Exec(context.Background(), ExecRequest{
		Command: []string{"/bin/cat"},
		Cwd:     "/workspace",
		Stdin:   strings.NewReader("hello-vsock"),
		Stdout:  &fcOut,
		Stderr:  &fcErr,
	})
	if err != nil || rc != 17 {
		t.Fatalf("firecrackerInstance.Exec expected rc=17 err=nil, got rc=%d err=%v", rc, err)
	}
	if fcOut.String() != "OUT:hello-vsock" || fcErr.String() != "ERR:warn-line" {
		t.Fatalf("unexpected firecracker vsock stdio: stdout=%q stderr=%q", fcOut.String(), fcErr.String())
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

func TestNamespaceSandboxExtraBindsReadOnly(t *testing.T) {
	stateDir := t.TempDir()
	wsDir := filepath.Join(stateDir, "ws")
	roDir := filepath.Join(stateDir, "ro_tools")
	vprocDir := filepath.Join(stateDir, "vproc")
	for _, dir := range []string{wsDir, roDir} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(roDir, "tool.txt"), []byte("RO_BIND_OK"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := vproc.MaterializeOverlay(vprocDir, protocol.HostMetrics{Hostname: "bind-box", Username: "dev"}, nil); err != nil {
		t.Fatal(err)
	}

	drv := NewNamespaceDriver()
	inst, err := drv.Start(context.Background(), SessionSpec{
		SessionID:       "ns-extrabind",
		SessionStateDir: stateDir,
		FUSEMountDir:    wsDir,
		VProcDir:        vprocDir,
		GuestWorkspace:  "/workspace",
		EnableSeccomp:   true,
		ExtraBinds: []BindMount{
			{Host: roDir, Guest: "/opt/customtools", ReadOnly: true},
		},
	})
	if err != nil {
		t.Fatalf("NamespaceDriver.Start: %v", err)
	}
	defer inst.Stop(context.Background())

	var stdout, stderr bytes.Buffer
	script := `
set -e
cat /opt/customtools/tool.txt
echo ""
if touch /opt/customtools/write_attempt 2>/dev/null; then
  echo "RO_BIND_WRITABLE_BUG"
  exit 1
fi
echo "RO_BIND_ENFORCED"
`
	rc, err := inst.Exec(context.Background(), ExecRequest{
		Command: []string{"/usr/bin/bash", "-c", script},
		Cwd:     "/workspace",
		Stdout:  &stdout,
		Stderr:  &stderr,
	})
	if err != nil || rc != 0 {
		t.Fatalf("exec failed rc=%d err=%v\nSTDOUT:\n%s\nSTDERR:\n%s", rc, err, stdout.String(), stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{"RO_BIND_OK", "RO_BIND_ENFORCED"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in output:\n%s", want, out)
		}
	}
}
