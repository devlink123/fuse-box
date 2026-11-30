package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/devlink123/fuse-box/internal/pathmap"
	"github.com/devlink123/fuse-box/internal/policy"
	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/devlink123/fuse-box/internal/transport"
)

func TestAgentAtomicWriteOptimisticCheckExecIdempotencyAndPortForward(t *testing.T) {
	root := t.TempDir()
	mapper, err := pathmap.NewMapper(pathmap.Config{
		WorkspacePrefix:  "/workspace",
		HostRoot:         root,
		WindowsSemantics: true,
		CaseSensitive:    false,
	})
	if err != nil {
		t.Fatal(err)
	}

	ag, err := New(Config{
		ListenAddr:          "127.0.0.1:0",
		AuthToken:           "tok-abc",
		Mapper:              mapper,
		Policy:              policy.NewEngine(policy.DefaultConfig(), nil),
		LargeFileGuardBytes: 4096,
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

	var (
		mu       sync.Mutex
		stdout   bytes.Buffer
		exitCh   = make(chan protocol.ExecExitNotification, 4)
		watchCh  = make(chan protocol.WatchEvent, 16)
		fwdRelay *transport.PortForwarder
	)

	client := transport.NewClient(transport.ClientConfig{
		URL:       "ws://" + addr + protocol.TunnelPath,
		AuthToken: "tok-abc",
		NotificationHandler: func(env *protocol.Envelope) {
			if fwdRelay != nil && fwdRelay.HandleNotification(env) {
				return
			}
			switch env.Method {
			case protocol.MethodExecOutput:
				var out protocol.ExecOutputNotification
				if json.Unmarshal(env.Params, &out) == nil && out.Stream == "stdout" {
					mu.Lock()
					stdout.Write(out.Data)
					mu.Unlock()
				}
			case protocol.MethodExecExit:
				var ex protocol.ExecExitNotification
				if json.Unmarshal(env.Params, &ex) == nil {
					exitCh <- ex
				}
			case protocol.MethodFSWatchEvent:
				var batch protocol.WatchEventBatch
				if json.Unmarshal(env.Params, &batch) == nil {
					for _, ev := range batch.Events {
						select {
						case watchCh <- ev:
						default:
						}
					}
				}
			}
		},
	})
	if err := client.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	fwdRelay = transport.NewPortForwarder(client, "sess-1")
	defer fwdRelay.Close()

	var openResp protocol.SessionOpenResponse
	if err := client.Call(context.Background(), "sess-1", "", protocol.MethodSessionOpen, protocol.SessionOpenRequest{
		SessionID:      "sess-1",
		ClientVersion:  "test",
		WorkspaceMount: "/workspace",
	}, &openResp); err != nil {
		t.Fatalf("session.open: %v", err)
	}

	// 1. Atomic write_all + optimistic mtime conflict check (ESTALE).
	var writeResp protocol.WriteAllResponse
	if err := client.Call(context.Background(), "sess-1", "idem-w1", protocol.MethodFSWriteAll, protocol.WriteAllRequest{
		Path: "/hello.cs",
		Data: []byte("v1"),
		Mode: 0644,
	}, &writeResp); err != nil {
		t.Fatalf("write_all: %v", err)
	}
	origMtime := writeResp.Attr.MtimeNs

	// Simulate external modification on host, then verify expected_mtime_ns triggers ESTALE.
	time.Sleep(15 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(root, "hello.cs"), []byte("external-edit"), 0644); err != nil {
		t.Fatal(err)
	}
	err = client.Call(context.Background(), "sess-1", "idem-w2", protocol.MethodFSWriteAll, protocol.WriteAllRequest{
		Path:            "/hello.cs",
		Data:            []byte("v2"),
		ExpectedMtimeNs: origMtime,
	}, &writeResp)
	if rpcErr := protocol.AsRPCError(err); rpcErr == nil || rpcErr.Errno != protocol.ErrnoSTALE {
		t.Fatalf("expected ESTALE on concurrent host edit, got %v", err)
	}

	// 2. Two-step case-only rename (hello.cs -> Hello.cs).
	var renAttr protocol.FileAttr
	if err := client.Call(context.Background(), "sess-1", "idem-ren1", protocol.MethodFSRename, protocol.RenameRequest{
		OldPath: "/hello.cs",
		NewPath: "/Hello.cs",
	}, &renAttr); err != nil {
		t.Fatalf("case-only rename failed: %v", err)
	}
	if renAttr.RealName != "Hello.cs" {
		t.Fatalf("expected RealName Hello.cs, got %q", renAttr.RealName)
	}

	// 3. Large-file threshold guard (EFBIG > 4096 bytes).
	bigData := bytes.Repeat([]byte("x"), 8192)
	if err := os.WriteFile(filepath.Join(root, "big.bin"), bigData, 0644); err != nil {
		t.Fatal(err)
	}
	err = client.Call(context.Background(), "sess-1", "", protocol.MethodFSReadAll, protocol.ReadAllRequest{
		Path: "/big.bin",
	}, nil)
	if rpcErr := protocol.AsRPCError(err); rpcErr == nil || rpcErr.Errno != protocol.ErrnoFBIG {
		t.Fatalf("expected EFBIG for large unwindowed read, got %v", err)
	}

	// 4. Push-down exec + idempotent reattach + process-tree termination.
	var execStart protocol.ExecStartResponse
	if err := client.Call(context.Background(), "sess-1", "idem-exec-1", protocol.MethodExecStart, protocol.ExecStartRequest{
		Command: "echo side-effect-once && sleep 5",
		Cwd:     "/",
	}, &execStart); err != nil {
		t.Fatalf("exec.start: %v", err)
	}

	// Retry with same idempotency key must reattach rather than spawning a second process!
	var reattach protocol.ExecStartResponse
	if err := client.Call(context.Background(), "sess-1", "idem-exec-1", protocol.MethodExecStart, protocol.ExecStartRequest{
		Command: "echo side-effect-once && sleep 5",
		Cwd:     "/",
	}, &reattach); err != nil {
		t.Fatalf("exec.start reattach: %v", err)
	}
	if !reattach.Reattached || reattach.ExecID != execStart.ExecID {
		t.Fatalf("expected idempotent reattach, got %+v", reattach)
	}

	// Kill process tree via exec.signal.
	if err := client.Call(context.Background(), "sess-1", "", protocol.MethodExecSignal, protocol.ExecSignalRequest{
		ExecID: execStart.ExecID,
		Signal: "SIGKILL",
		Tree:   true,
	}, nil); err != nil {
		t.Fatalf("exec.signal: %v", err)
	}
	select {
	case <-exitCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for killed process tree to exit")
	}

	// 5. Verify fsnotify watch notification arrived.
	select {
	case <-watchCh:
	case <-time.After(1 * time.Second):
		t.Fatalf("expected fs.watch_event from host watcher")
	}

	// 6. Verify TCP port-forward relay over same WebSocket tunnel (e.g. host web dev server).
	hostWeb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("dev-server-ok"))
	}))
	defer hostWeb.Close()
	hostPort := hostWeb.Listener.Addr().(*net.TCPAddr).Port

	localFwdAddr, err := fwdRelay.Bind("127.0.0.1:0", "127.0.0.1", hostPort)
	if err != nil {
		t.Fatalf("fwd bind: %v", err)
	}
	resp, err := http.Get("http://" + localFwdAddr + "/")
	if err != nil {
		t.Fatalf("http over port forward failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "dev-server-ok" {
		t.Fatalf("unexpected port-forward response: %q", string(body))
	}
}

func TestAgentFSOpenAppendWriteAt(t *testing.T) {
	root := t.TempDir()
	mapper, err := pathmap.NewMapper(pathmap.Config{
		WorkspacePrefix:  "/workspace",
		HostRoot:         root,
		WindowsSemantics: true,
		CaseSensitive:    false,
	})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := New(Config{
		ListenAddr:          "127.0.0.1:0",
		AuthToken:           "tok-append",
		Mapper:              mapper,
		LargeFileGuardBytes: 4096,
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := ag.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	client := transport.NewClient(transport.ClientConfig{
		URL:       "ws://" + addr + protocol.TunnelPath,
		AuthToken: "tok-append",
	})
	if err := client.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	ctx := context.Background()
	var openResp protocol.SessionOpenResponse
	if err := client.Call(ctx, "sess-app", "", protocol.MethodSessionOpen, protocol.SessionOpenRequest{
		SessionID:      "sess-app",
		ClientVersion:  "test",
		WorkspaceMount: "/workspace",
	}, &openResp); err != nil {
		t.Fatalf("session.open: %v", err)
	}

	if err := os.WriteFile(filepath.Join(root, "log.txt"), []byte("base|"), 0644); err != nil {
		t.Fatal(err)
	}

	var op protocol.OpenResponse
	if err := client.Call(ctx, "sess-app", "", protocol.MethodFSOpen, protocol.OpenRequest{
		Path:  "/log.txt",
		Flags: "rdwr|append",
	}, &op); err != nil {
		t.Fatalf("fs.open rdwr|append: %v", err)
	}

	// Offsets are intentionally stale/bogus: append semantics must win and
	// WriteAt on an O_APPEND file must not surface as EIO.
	for i, chunk := range []string{"one|", "two|"} {
		var wr protocol.WriteAtResponse
		if err := client.Call(ctx, "sess-app", "", protocol.MethodFSWriteAt, protocol.WriteAtRequest{
			HandleID: op.HandleID,
			Offset:   int64(i), // stale offset
			Data:     []byte(chunk),
		}, &wr); err != nil {
			t.Fatalf("fs.write_at append chunk %d: %v", i, err)
		}
		if wr.Written != len(chunk) {
			t.Fatalf("written=%d want %d", wr.Written, len(chunk))
		}
	}

	// rdwr handle can still read back through ReadAt.
	var rd protocol.ReadAtResponse
	if err := client.Call(ctx, "sess-app", "", protocol.MethodFSReadAt, protocol.ReadAtRequest{
		HandleID: op.HandleID,
		Offset:   0,
		Length:   64,
	}, &rd); err != nil {
		t.Fatalf("fs.read_at: %v", err)
	}
	if string(rd.Data) != "base|one|two|" {
		t.Fatalf("read_at via rdwr|append handle = %q", rd.Data)
	}

	if err := client.Call(ctx, "sess-app", "", protocol.MethodFSClose, protocol.HandleRequest{HandleID: op.HandleID}, nil); err != nil {
		t.Fatalf("fs.close: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(root, "log.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "base|one|two|" {
		t.Fatalf("file content = %q, want %q", got, "base|one|two|")
	}

	// A plain rdwr handle still honours explicit offsets (non-append path).
	var op2 protocol.OpenResponse
	if err := client.Call(ctx, "sess-app", "", protocol.MethodFSOpen, protocol.OpenRequest{
		Path:  "/log.txt",
		Flags: "rdwr",
	}, &op2); err != nil {
		t.Fatalf("fs.open rdwr: %v", err)
	}
	var wr2 protocol.WriteAtResponse
	if err := client.Call(ctx, "sess-app", "", protocol.MethodFSWriteAt, protocol.WriteAtRequest{
		HandleID: op2.HandleID,
		Offset:   0,
		Data:     []byte("BASE"),
	}, &wr2); err != nil {
		t.Fatalf("fs.write_at rdwr: %v", err)
	}
	_ = client.Call(ctx, "sess-app", "", protocol.MethodFSClose, protocol.HandleRequest{HandleID: op2.HandleID}, nil)
	got, _ = os.ReadFile(filepath.Join(root, "log.txt"))
	if string(got) != "BASE|one|two|" {
		t.Fatalf("non-append write_at content = %q", got)
	}
}
