//go:build linux

package integration

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/devlink123/fuse-box/internal/agent"
	"github.com/devlink123/fuse-box/internal/fusefs"
	"github.com/devlink123/fuse-box/internal/pathmap"
	"github.com/devlink123/fuse-box/internal/protocol"
)

func TestKiriBindLiveFUSEMount(t *testing.T) {
	requireKiriAndFUSE(t)
	for _, allow := range []bool{false, true} {
		allow := allow
		name := "deny-other"
		if allow {
			name = "allow-other"
		}
		t.Run(name, func(t *testing.T) {
			tmp := t.TempDir()
			hostDir := filepath.Join(tmp, "host")
			mountDir := filepath.Join(tmp, "mount")
			sockPath := filepath.Join(tmp, "ctrl.sock")
			if err := os.MkdirAll(hostDir, 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(mountDir, 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(hostDir, "README.md"), []byte("hello-fuse\n"), 0644); err != nil {
				t.Fatal(err)
			}
			mapper, err := pathmap.NewMapper(pathmap.Config{WorkspacePrefix: "/workspace", HostRoot: hostDir, CaseSensitive: true})
			if err != nil {
				t.Fatal(err)
			}
			ag, err := agent.New(agent.Config{ListenAddr: "127.0.0.1:0", AuthToken: "t", Mapper: mapper, EnableWatcher: true})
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
				AuthToken:      "t",
				SessionID:      "repro-" + name,
				WorkspaceMount: "/workspace",
				ControlSock:    sockPath,
			})
			if err := ctrl.Connect(context.Background()); err != nil {
				t.Fatal(err)
			}
			defer ctrl.Close()
			mnt, err := fusefs.MountFUSE(mountDir, ctrl, fusefs.MountOptions{AllowOther: allow})
			if err != nil {
				t.Fatalf("MountFUSE allow_other=%v: %v", allow, err)
			}
			defer mnt.Unmount()
			got, err := os.ReadFile(filepath.Join(mountDir, "README.md"))
			if err != nil {
				t.Fatalf("read via FUSE: %v", err)
			}
			t.Logf("host-side FUSE read allow_other=%v: %q", allow, got)

			cname := "eexist-fuse-" + name
			_ = exec.Command("kiri", "rm", "-f", cname).Run()
			cmd := exec.Command("kiri", "run", "--rm", "--init", "--name", cname,
				"--cap-drop", "ALL", "--security-opt", "no-new-privileges",
				"--workdir", "/workspace",
				"-v", mountDir+":/workspace:rw",
				"debian:bookworm-slim", "sh", "-c", "cat /workspace/README.md; echo FUSE_IN_KIRI_OK")
			out, err := cmd.CombinedOutput()
			t.Logf("kiri run allow_other=%v err=%v\n%s", allow, err, out)
			if !allow {
				if err == nil {
					t.Fatalf("expected kiri run without allow_other to fail; got success: %s", out)
				}
				if !bytes.Contains(out, []byte("File exists")) && !bytes.Contains(out, []byte("error 17")) {
					t.Fatalf("expected kiri EEXIST without allow_other, got: %v\n%s", err, out)
				}
				return
			}
			if err != nil {
				t.Fatalf("kiri run allow_other=%v failed: %v\n%s", allow, err, out)
			}
			if !bytes.Contains(out, []byte("FUSE_IN_KIRI_OK")) {
				t.Fatalf("missing FUSE_IN_KIRI_OK: %s", out)
			}
		})
	}
}
