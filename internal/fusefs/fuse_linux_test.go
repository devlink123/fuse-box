//go:build linux

package fusefs

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/devlink123/fuse-box/internal/agent"
	"github.com/devlink123/fuse-box/internal/pathmap"
	"github.com/devlink123/fuse-box/internal/protocol"
)

func TestLiveFUSEMountReadWriteCaseRenameAndLargeGuard(t *testing.T) {
	if _, err := os.Stat("/dev/fuse"); err != nil {
		t.Skip("/dev/fuse not available")
	}

	hostDir := t.TempDir()
	mountDir := filepath.Join(t.TempDir(), "workspace")
	vprocDir := filepath.Join(t.TempDir(), "vproc")
	sockPath := filepath.Join(t.TempDir(), "ctrl.sock")

	if err := os.WriteFile(filepath.Join(hostDir, "readme.txt"), []byte("hello from host pc\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// Create a 128 KB file (> 64 KB small threshold, > 32 KB test large-file guard below).
	bigPayload := bytes.Repeat([]byte("ABCD"), 16*1024) // 64 KB
	if err := os.WriteFile(filepath.Join(hostDir, "wave.bin"), bigPayload, 0644); err != nil {
		t.Fatal(err)
	}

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
		ListenAddr:          "127.0.0.1:0",
		AuthToken:           "fuse-test-token",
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
	defer ag.Close()

	ctrl := NewController(ControllerConfig{
		ServerURL:      "ws://" + addr + protocol.TunnelPath,
		AuthToken:      "fuse-test-token",
		SessionID:      "fuse-sess-1",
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

	// 1. Read existing file through kernel FUSE VFS.
	got, err := os.ReadFile(filepath.Join(mountDir, "readme.txt"))
	if err != nil {
		t.Fatalf("ReadFile via FUSE: %v", err)
	}
	if string(got) != "hello from host pc\n" {
		t.Fatalf("unexpected content: %q", string(got))
	}

	// 2. Write new file through kernel FUSE VFS -> verify atomic arrival on hostDir.
	if err := os.Mkdir(filepath.Join(mountDir, "src"), 0755); err != nil {
		t.Fatalf("Mkdir via FUSE: %v", err)
	}
	targetGuest := filepath.Join(mountDir, "src", "app.cs")
	if err := os.WriteFile(targetGuest, []byte("namespace App {}"), 0644); err != nil {
		t.Fatalf("WriteFile via FUSE: %v", err)
	}
	hostBytes, err := os.ReadFile(filepath.Join(hostDir, "src", "app.cs"))
	if err != nil || string(hostBytes) != "namespace App {}" {
		t.Fatalf("host file mismatch: %q, %v", string(hostBytes), err)
	}

	// 3. Case-only rename via FUSE (app.cs -> App.cs).
	if err := os.Rename(targetGuest, filepath.Join(mountDir, "src", "App.cs")); err != nil {
		t.Fatalf("case-only Rename via FUSE: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(mountDir, "src"))
	if err != nil || len(entries) != 1 || entries[0].Name() != "App.cs" {
		t.Fatalf("expected [App.cs], got %+v, err=%v", entries, err)
	}

	// 4. Windows reserved name rejected via FUSE with EINVAL.
	if err := os.WriteFile(filepath.Join(mountDir, "CON.txt"), []byte("bad"), 0644); err == nil {
		t.Fatalf("expected CON.txt creation to fail with EINVAL")
	}

	// 5. Large-file sequential slurp (> 32 KB guard) fails with EFBIG, while non-zero offset window read succeeds!
	if _, err := os.ReadFile(filepath.Join(mountDir, "wave.bin")); !errors.Is(err, syscall.EFBIG) {
		t.Fatalf("expected EFBIG on full slurp of wave.bin, got %v", err)
	}
	f, err := os.Open(filepath.Join(mountDir, "wave.bin"))
	if err != nil {
		t.Fatalf("Open wave.bin: %v", err)
	}
	winBuf := make([]byte, 128)
	n, err := f.ReadAt(winBuf, 4096)
	_ = f.Close()
	if err != nil || n != 128 || !bytes.HasPrefix(winBuf, []byte("ABCD")) {
		t.Fatalf("expected windowed ReadAt at offset 4096 to succeed, n=%d, err=%v", n, err)
	}

	// 5b. Once a sequential slurp trips the guard, retries/continuation at or
	// beyond the guard threshold on the SAME handle keep returning EFBIG.
	sf, err := os.Open(filepath.Join(mountDir, "wave.bin"))
	if err != nil {
		t.Fatalf("Open wave.bin (sequential): %v", err)
	}
	seqBuf := make([]byte, 4096)
	var seqErr error
	for i := 0; i < 64 && seqErr == nil; i++ {
		_, seqErr = sf.Read(seqBuf)
	}
	if !errors.Is(seqErr, syscall.EFBIG) {
		_ = sf.Close()
		t.Fatalf("expected sequential Read loop to trip EFBIG, got %v", seqErr)
	}
	for _, retryOff := range []int64{32 * 1024, 32 * 1024, 48 * 1024} {
		if _, rerr := sf.ReadAt(seqBuf, retryOff); !errors.Is(rerr, syscall.EFBIG) {
			_ = sf.Close()
			t.Fatalf("expected EFBIG retry at off=%d after guard tripped, got %v", retryOff, rerr)
		}
	}
	_ = sf.Close()

	// 6. Synthetic /proc files materialized from HostMetrics.
	cpuinfo, err := os.ReadFile(filepath.Join(vprocDir, "proc", "cpuinfo"))
	if err != nil || !bytes.Contains(cpuinfo, []byte("processor")) {
		t.Fatalf("expected synthetic /proc/cpuinfo, err=%v", err)
	}

	t.Run("rename before close", func(t *testing.T) {
		tmp := filepath.Join(mountDir, "draft.tmp")
		f, err := os.Create(tmp)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString("edited draft"); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(mountDir, "draft.txt")); err != nil {
			t.Fatal(err)
		}
		if err := f.Sync(); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(filepath.Join(hostDir, "draft.txt")); err != nil || string(got) != "edited draft" {
			t.Fatalf("saved file on host: %q, %v", got, err)
		}
		if _, err := os.Stat(filepath.Join(hostDir, "draft.tmp")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("temporary name still exists: %v", err)
		}
	})
	// Give fsnotify a brief settle before unmount.
	time.Sleep(30 * time.Millisecond)
}
