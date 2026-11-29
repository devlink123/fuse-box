//go:build linux

package fusefs

import (
	"bytes"
	"context"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/devlink123/fuse-box/internal/agent"
	"github.com/devlink123/fuse-box/internal/pathmap"
	"github.com/devlink123/fuse-box/internal/protocol"
	"golang.org/x/sys/unix"
)

// startPOSIXLiveMount starts a FUSE workspace with Linux/Kiri-like mapping
// (case-sensitive, no Windows semantics) and a logger that captures go-fuse
// server messages, including unimplemented-opcode warnings.
func startPOSIXLiveMount(t *testing.T) (hostDir, mountDir string, logs *bytes.Buffer, cleanup func()) {
	t.Helper()
	if _, err := os.Stat("/dev/fuse"); err != nil {
		t.Skip("/dev/fuse not available")
	}

	hostDir = t.TempDir()
	mountDir = filepath.Join(t.TempDir(), "workspace")
	vprocDir := filepath.Join(t.TempDir(), "vproc")
	sockPath := filepath.Join(t.TempDir(), "ctrl.sock")

	mapper, err := pathmap.NewMapper(pathmap.Config{
		WorkspacePrefix:  mountDir,
		HostRoot:         hostDir,
		WindowsSemantics: false,
		CaseSensitive:    true,
	})
	if err != nil {
		t.Fatal(err)
	}

	ag, err := agent.New(agent.Config{
		ListenAddr:          "127.0.0.1:0",
		AuthToken:           "fuse-gaps-token",
		Mapper:              mapper,
		SmallFileMaxBytes:   8 * 1024,
		LargeFileGuardBytes: 32 * 1024,
		EnableWatcher:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := ag.Start()
	if err != nil {
		t.Fatal(err)
	}

	ctrl := NewController(ControllerConfig{
		ServerURL:      "ws://" + addr + protocol.TunnelPath,
		AuthToken:      "fuse-gaps-token",
		SessionID:      "fuse-gaps-sess",
		WorkspaceMount: mountDir,
		ControlSock:    sockPath,
		VProcDir:       vprocDir,
	})
	if err := ctrl.Connect(context.Background()); err != nil {
		ag.Close()
		t.Fatalf("ctrl.Connect: %v", err)
	}

	logs = new(bytes.Buffer)
	mnt, err := MountFUSE(mountDir, ctrl, MountOptions{
		Logger: log.New(logs, "fusefs-test: ", 0),
	})
	if err != nil {
		ctrl.Close()
		ag.Close()
		t.Fatalf("MountFUSE: %v", err)
	}

	cleanup = func() {
		done := make(chan struct{})
		go func() {
			_ = mnt.Unmount()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			// Do not wait on fusermount: a wedged FUSE request can block it too.
			go func() { _ = exec.Command("fusermount3", "-uz", mountDir).Run() }()
			t.Logf("FUSE unmount of %s timed out; requested lazy unmount", mountDir)
		}
		ctrl.Close()
		ag.Close()
	}
	return hostDir, mountDir, logs, cleanup
}

func TestLiveFUSESymlinkCreateAndFollow(t *testing.T) {
	hostDir, mountDir, _, cleanup := startPOSIXLiveMount(t)
	defer cleanup()

	targetDir := filepath.Join(mountDir, "lib")
	if err := os.Mkdir(targetDir, 0755); err != nil {
		t.Fatalf("mkdir lib via FUSE: %v", err)
	}
	if err := os.WriteFile(filepath.Join(targetDir, "marker.txt"), []byte("from-lib\n"), 0644); err != nil {
		t.Fatalf("write marker via FUSE: %v", err)
	}

	linkPath := filepath.Join(mountDir, "lib64")
	if err := os.Symlink("lib", linkPath); err != nil {
		t.Fatalf("ln -s lib lib64 via FUSE: %v", err)
	}

	got, err := os.Readlink(linkPath)
	if err != nil {
		t.Fatalf("readlink via FUSE: %v", err)
	}
	if got != "lib" {
		t.Fatalf("readlink got %q, want %q", got, "lib")
	}

	followed, err := os.ReadFile(filepath.Join(mountDir, "lib64", "marker.txt"))
	if err != nil {
		t.Fatalf("follow symlink via FUSE: %v", err)
	}
	if string(followed) != "from-lib\n" {
		t.Fatalf("followed content %q", followed)
	}

	hostLink, err := os.Lstat(filepath.Join(hostDir, "lib64"))
	if err != nil {
		t.Fatalf("host lstat lib64: %v", err)
	}
	if hostLink.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("host lib64 is not a symlink: mode=%v", hostLink.Mode())
	}
	hostTarget, err := os.Readlink(filepath.Join(hostDir, "lib64"))
	if err != nil || hostTarget != "lib" {
		t.Fatalf("host readlink lib64: %q, %v", hostTarget, err)
	}
}

func TestLiveFUSEChmodPlusXPersistsAndExecutes(t *testing.T) {
	hostDir, mountDir, _, cleanup := startPOSIXLiveMount(t)
	defer cleanup()

	// Existing 0644 file — this is the python venv / pip failure mode.
	scriptName := "runme"
	hostPath := filepath.Join(hostDir, scriptName)
	mountPath := filepath.Join(mountDir, scriptName)
	body := []byte("#!/bin/sh\necho chmod-persist-ok\n")
	if err := os.WriteFile(mountPath, body, 0644); err != nil {
		t.Fatalf("create 0644 script via FUSE: %v", err)
	}

	hostInfo, err := os.Stat(hostPath)
	if err != nil {
		t.Fatalf("host stat before chmod: %v", err)
	}
	if hostInfo.Mode().Perm()&0111 != 0 {
		t.Fatalf("expected host file to start without +x, mode=%o", hostInfo.Mode().Perm())
	}

	if err := os.Chmod(mountPath, 0755); err != nil {
		t.Fatalf("chmod +x via FUSE: %v", err)
	}

	hostInfo, err = os.Stat(hostPath)
	if err != nil {
		t.Fatalf("host stat after chmod: %v", err)
	}
	if hostInfo.Mode().Perm()&0111 == 0 {
		t.Fatalf("chmod +x did not persist on host, mode=%o", hostInfo.Mode().Perm())
	}

	mntInfo, err := os.Stat(mountPath)
	if err != nil {
		t.Fatalf("FUSE stat after chmod: %v", err)
	}
	if mntInfo.Mode().Perm()&0111 == 0 {
		t.Fatalf("FUSE getattr hid +x after chmod, mode=%o", mntInfo.Mode().Perm())
	}

	// Prove the kernel sees +x on the FUSE inode. Do not exec the
	// FUSE path as a shebang binary here: that can wedge the mount
	// (uninterruptible sleep) under the race detector and hang CI.
	// In-container exec is covered by TestLiveKiriFUSESymlinkChmodStatx
	// and TestLiveKiriCLIBindAndOCIUser.
	if err := unix.Access(mountPath, unix.X_OK); err != nil {
		t.Fatalf("access X_OK via FUSE after chmod +x: %v", err)
	}
}

func TestLiveFUSEStatxDoesNotLogUnimplemented(t *testing.T) {
	_, mountDir, logs, cleanup := startPOSIXLiveMount(t)
	defer cleanup()

	marker := filepath.Join(mountDir, "statx-target.txt")
	if err := os.WriteFile(marker, []byte("statx\n"), 0644); err != nil {
		t.Fatalf("write statx target: %v", err)
	}

	var stx unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, marker, 0, unix.STATX_BASIC_STATS, &stx); err != nil {
		t.Fatalf("statx via FUSE: %v", err)
	}
	if stx.Size != 6 {
		t.Fatalf("statx size=%d, want 6", stx.Size)
	}
	if stx.Mode&unix.S_IFREG == 0 {
		t.Fatalf("statx mode=%o, want regular file", stx.Mode)
	}

	logged := logs.String()
	if bytes.Contains([]byte(logged), []byte("Unimplemented opcode")) || bytes.Contains([]byte(logged), []byte("OPCODE-52")) {
		t.Fatalf("FUSE server logged unimplemented STATX: %s", logged)
	}
}

func TestLiveFUSEChmodPlusXWindowsSemanticsLinuxHost(t *testing.T) {
	if _, err := os.Stat("/dev/fuse"); err != nil {
		t.Skip("/dev/fuse not available")
	}

	hostDir := t.TempDir()
	mountDir := filepath.Join(t.TempDir(), "workspace")
	vprocDir := filepath.Join(t.TempDir(), "vproc")
	sockPath := filepath.Join(t.TempDir(), "ctrl.sock")

	mapper, err := pathmap.NewMapper(pathmap.Config{
		WorkspacePrefix:  mountDir,
		HostRoot:         hostDir,
		WindowsSemantics: true,
		CaseSensitive:    false,
	})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := agent.New(agent.Config{
		ListenAddr:        "127.0.0.1:0",
		AuthToken:         "fuse-gaps-win-token",
		Mapper:            mapper,
		SmallFileMaxBytes: 8 * 1024,
		EnableWatcher:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := ag.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	ctrl := NewController(ControllerConfig{
		ServerURL:      "ws://" + addr + protocol.TunnelPath,
		AuthToken:      "fuse-gaps-win-token",
		SessionID:      "fuse-gaps-win",
		WorkspaceMount: mountDir,
		ControlSock:    sockPath,
		VProcDir:       vprocDir,
	})
	if err := ctrl.Connect(context.Background()); err != nil {
		t.Fatalf("ctrl.Connect: %v", err)
	}
	defer ctrl.Close()

	mnt, err := MountFUSE(mountDir, ctrl, MountOptions{})
	if err != nil {
		t.Fatalf("MountFUSE: %v", err)
	}
	defer mnt.Unmount()

	// Extensionless name, like .venv/bin/pip.
	mountPath := filepath.Join(mountDir, "pip")
	if err := os.WriteFile(mountPath, []byte("#!/bin/sh\necho win-sem-ok\n"), 0644); err != nil {
		t.Fatalf("write pip: %v", err)
	}
	if err := os.Chmod(mountPath, 0755); err != nil {
		t.Fatalf("chmod +x via FUSE: %v", err)
	}
	info, err := os.Stat(mountPath)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm()&0111 == 0 {
		t.Fatalf("WindowsSemantics hid host +x on Linux for extensionless file, mode=%o", info.Mode().Perm())
	}
	if err := syscall.Access(mountPath, unix.X_OK); err != nil {
		t.Fatalf("access X_OK via FUSE: %v", err)
	}
}
