package bashproxy

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/devlink123/fuse-box/internal/fusefs"
	"github.com/devlink123/fuse-box/internal/pidmap"
	"github.com/devlink123/fuse-box/internal/protocol"
)

func TestTranslateVenvActivation(t *testing.T) {
	cases := []struct {
		name     string
		cmd      string
		cwd      string
		wantOK   bool
		wantVenv string
		wantRest string
	}{
		{
			name:     "relative source &&",
			cmd:      "source .venv/bin/activate && pytest -q",
			cwd:      "/workspace",
			wantOK:   true,
			wantVenv: "/workspace/.venv",
			wantRest: "pytest -q",
		},
		{
			name:     "dot activate absolute",
			cmd:      ". /workspace/sub/.venv/bin/activate && python -m unittest",
			cwd:      "/workspace",
			wantOK:   true,
			wantVenv: "/workspace/sub/.venv",
			wantRest: "python -m unittest",
		},
		{
			name:     "quoted semicolon windows Scripts",
			cmd:      `source ".venv/Scripts/activate"; pip list`,
			cwd:      "/workspace/app",
			wantOK:   true,
			wantVenv: "/workspace/app/.venv",
			wantRest: "pip list",
		},
		{
			name:   "outside workspace ignored",
			cmd:    "source /opt/venv/bin/activate && python app.py",
			cwd:    "/workspace",
			wantOK: false,
		},
		{
			name:   "bare activate without rest ignored",
			cmd:    "source .venv/bin/activate",
			cwd:    "/workspace",
			wantOK: false,
		},
		{
			name:   "plain command untouched",
			cmd:    "pytest -q",
			cwd:    "/workspace",
			wantOK: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			venv, rest, ok := TranslateVenvActivation(tc.cmd, tc.cwd, "/workspace")
			if ok != tc.wantOK {
				t.Fatalf("ok=%v want %v (venv=%q rest=%q)", ok, tc.wantOK, venv, rest)
			}
			if !ok {
				return
			}
			if venv != tc.wantVenv || rest != tc.wantRest {
				t.Fatalf("got venv=%q rest=%q, want venv=%q rest=%q", venv, rest, tc.wantVenv, tc.wantRest)
			}
		})
	}
}

func TestRunFuseboxLogsViaControlSocket(t *testing.T) {
	sockDir := t.TempDir()
	sockPath := filepath.Join(sockDir, "ctrl.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Skipf("unix socket unavailable on this host: %v", err)
	}
	defer ln.Close()
	defer os.Remove(sockPath)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var req fusefs.ControlRequest
				if err := json.NewDecoder(c).Decode(&req); err != nil {
					return
				}
				enc := json.NewEncoder(c)
				switch req.Op {
				case "sys_snapshot":
					_ = enc.Encode(fusefs.ControlStreamFrame{
						Kind: "snapshot",
						Snapshot: &fusefs.SysSnapshotResult{
							Processes: []pidmap.Entry{
								{VPID: 1002, ExecID: "exec-1", Command: "npm run dev", Running: true},
							},
						},
					})
				case "exec_logs":
					if req.VPID == 1002 || req.ExecID == "exec-1" {
						_ = enc.Encode(fusefs.ControlStreamFrame{
							Kind: "logs",
							ExecLogs: &protocol.ExecLogsResponse{
								Found:   true,
								ExecID:  "exec-1",
								Running: true,
								Stdout:  []byte("server listening on 5173\n"),
								Stderr:  []byte("warn: hot reload\n"),
							},
						})
					} else {
						_ = enc.Encode(fusefs.ControlStreamFrame{
							Kind:     "logs",
							ExecLogs: &protocol.ExecLogsResponse{Found: false},
						})
					}
				}
			}(conn)
		}
	}()

	r := &Runner{ControlSock: sockPath, WorkspaceMount: "/workspace"}

	// List mode (no args).
	var out, errBuf bytes.Buffer
	rc := r.RunEntrypoint("fusebox-logs", nil, "/workspace", nil, nil, &out, &errBuf)
	if rc != 0 || !strings.Contains(out.String(), "1002") || !strings.Contains(out.String(), "npm run dev") {
		t.Fatalf("list mode rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}

	// Fetch logs by VPID.
	out.Reset()
	errBuf.Reset()
	rc = r.RunEntrypoint("fusebox-logs", []string{"1002", "--tail", "1024"}, "/workspace", nil, nil, &out, &errBuf)
	if rc != 0 || !strings.Contains(out.String(), "5173") || !strings.Contains(errBuf.String(), "hot reload") {
		t.Fatalf("logs by vpid rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}

	// Stdout-only filter.
	out.Reset()
	errBuf.Reset()
	rc = r.RunEntrypoint("fusebox-logs", []string{"1002", "--stdout"}, "/workspace", nil, nil, &out, &errBuf)
	if rc != 0 || !strings.Contains(out.String(), "5173") || errBuf.Len() != 0 {
		t.Fatalf("stdout-only rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}
}
