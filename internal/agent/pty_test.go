package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devlink123/fuse-box/internal/pathmap"
	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/devlink123/fuse-box/internal/transport"
)

type chunkedReader struct {
	chunks [][]byte
}

func (r *chunkedReader) Read(p []byte) (int, error) {
	if len(r.chunks) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.chunks[0])
	r.chunks[0] = r.chunks[0][n:]
	if len(r.chunks[0]) == 0 {
		r.chunks = r.chunks[1:]
	}
	return n, nil
}

func pumpChunks(t *testing.T, chunks ...string) []string {
	t.Helper()
	a := &Agent{cfg: Config{Auditor: noopAuditor{}, MaxExecOutputBytes: 1 << 20}}
	r := &chunkedReader{}
	for _, c := range chunks {
		r.chunks = append(r.chunks, []byte(c))
	}
	var out []string
	a.pumpStream(r, func(data []byte, _ bool) { out = append(out, string(data)) })
	return out
}

func TestPumpStreamPreservesSplitUTF8AndANSI(t *testing.T) {
	// "\x1b[32m✓\x1b[0m ok 🚀" split inside both the 3-byte check mark and the 4-byte rocket.
	got := pumpChunks(t, "\x1b[32m\xe2", "\x9c", "\x93\x1b[0m ok \xf0\x9f", "\x9a\x80\r\n")
	want := "\x1b[32m✓\x1b[0m ok 🚀\r\n"
	if strings.Join(got, "") != want {
		t.Fatalf("split UTF-8/ANSI mangled:\n got %q\nwant %q", strings.Join(got, ""), want)
	}
	for _, chunk := range got {
		if strings.Contains(chunk, "?") {
			t.Fatalf("chunk contains replacement '?': %q", chunk)
		}
	}

	// Genuinely invalid bytes are still replaced, and a dangling prefix at EOF is flushed as '?'.
	got = pumpChunks(t, "a\xffb", "\x1b[0m\xe2\x9c")
	if j := strings.Join(got, ""); j != "a?b\x1b[0m??" {
		t.Fatalf("invalid UTF-8 handling: got %q", j)
	}

	// Legitimate U+FFFD survives sanitization.
	if s := string(sanitizeUTF8([]byte("x\uFFFDy"))); s != "x\uFFFDy" {
		t.Fatalf("U+FFFD should be preserved, got %q", s)
	}
}

func TestSplitIncompleteUTF8AndTermEnv(t *testing.T) {
	cases := []struct {
		in, complete, rest string
	}{
		{"abc", "abc", ""},
		{"ab\xe2", "ab", "\xe2"},
		{"ab\xe2\x9c", "ab", "\xe2\x9c"},
		{"ab\xe2\x9c\x93", "ab\xe2\x9c\x93", ""},
		{"\xf0\x9f\x9a", "", "\xf0\x9f\x9a"},
		{"\x1b[0m", "\x1b[0m", ""},
	}
	for _, c := range cases {
		complete, rest := splitIncompleteUTF8([]byte(c.in))
		if string(complete) != c.complete || string(rest) != c.rest {
			t.Errorf("splitIncompleteUTF8(%q) = (%q, %q), want (%q, %q)", c.in, complete, rest, c.complete, c.rest)
		}
	}

	env := withTermEnv([]string{"A=1"}, "")
	if !containsEnv(env, "TERM=xterm-256color") {
		t.Fatalf("default TERM missing: %v", env)
	}
	env = withTermEnv([]string{"TERM=screen"}, "")
	if !containsEnv(env, "TERM=screen") || len(env) != 1 {
		t.Fatalf("caller TERM should be kept: %v", env)
	}
	env = withTermEnv([]string{"TERM=screen"}, "vt100")
	if !containsEnv(env, "TERM=vt100") || containsEnv(env, "TERM=screen") {
		t.Fatalf("pty term should override: %v", env)
	}
	env = withTermEnv(nil, "xterm;rm -rf /")
	if !containsEnv(env, "TERM=xterm-256color") {
		t.Fatalf("unsafe term must be rejected: %v", env)
	}
}

func containsEnv(env []string, kv string) bool {
	for _, e := range env {
		if e == kv {
			return true
		}
	}
	return false
}

type execHarness struct {
	t      *testing.T
	client *transport.Client
	sid    string
	caps   protocol.Capabilities

	mu    sync.Mutex
	out   map[string]*bytes.Buffer
	exits map[string]chan protocol.ExecExitNotification
}

func newExecHarness(t *testing.T) *execHarness {
	t.Helper()
	root := t.TempDir()
	mapper, err := pathmap.NewMapper(pathmap.Config{
		WorkspacePrefix:  "/workspace",
		HostRoot:         root,
		WindowsSemantics: runtime.GOOS == "windows",
		CaseSensitive:    runtime.GOOS != "windows",
	})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := New(Config{ListenAddr: "127.0.0.1:0", AuthToken: "pty-tok", Mapper: mapper})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := ag.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ag.Close() })

	h := &execHarness{
		t:     t,
		sid:   "pty-sess",
		out:   make(map[string]*bytes.Buffer),
		exits: make(map[string]chan protocol.ExecExitNotification),
	}
	h.client = transport.NewClient(transport.ClientConfig{
		URL:       "ws://" + addr + protocol.TunnelPath,
		AuthToken: "pty-tok",
		NotificationHandler: func(env *protocol.Envelope) {
			switch env.Method {
			case protocol.MethodExecOutput:
				var o protocol.ExecOutputNotification
				if json.Unmarshal(env.Params, &o) == nil {
					h.mu.Lock()
					if h.out[o.ExecID] == nil {
						h.out[o.ExecID] = &bytes.Buffer{}
					}
					h.out[o.ExecID].Write(o.Data)
					h.mu.Unlock()
				}
			case protocol.MethodExecExit:
				var ex protocol.ExecExitNotification
				if json.Unmarshal(env.Params, &ex) == nil {
					h.exitCh(ex.ExecID) <- ex
				}
			}
		},
	})
	if err := h.client.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.client.Close() })

	var open protocol.SessionOpenResponse
	if err := h.client.Call(context.Background(), h.sid, "", protocol.MethodSessionOpen, protocol.SessionOpenRequest{
		SessionID: h.sid, ClientVersion: "test", WorkspaceMount: "/workspace",
	}, &open); err != nil {
		t.Fatalf("session.open: %v", err)
	}
	h.caps = open.Capabilities
	return h
}

func (h *execHarness) exitCh(execID string) chan protocol.ExecExitNotification {
	h.mu.Lock()
	defer h.mu.Unlock()
	ch := h.exits[execID]
	if ch == nil {
		ch = make(chan protocol.ExecExitNotification, 1)
		h.exits[execID] = ch
	}
	return ch
}

func (h *execHarness) call(method string, params, out any) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return h.client.Call(ctx, h.sid, "", method, params, out)
}

func (h *execHarness) start(req protocol.ExecStartRequest) protocol.ExecStartResponse {
	h.t.Helper()
	var resp protocol.ExecStartResponse
	if err := h.call(protocol.MethodExecStart, req, &resp); err != nil {
		h.t.Fatalf("exec.start: %v", err)
	}
	return resp
}

func (h *execHarness) output(execID string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if b := h.out[execID]; b != nil {
		return b.String()
	}
	return ""
}

func (h *execHarness) waitOutput(execID, substr string, timeout time.Duration) {
	h.t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if strings.Contains(h.output(execID), substr) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	h.t.Fatalf("timed out waiting for %q in output:\n%q", substr, h.output(execID))
}

func (h *execHarness) waitExit(execID string, timeout time.Duration) protocol.ExecExitNotification {
	h.t.Helper()
	select {
	case ex := <-h.exitCh(execID):
		return ex
	case <-time.After(timeout):
		h.t.Fatalf("timed out waiting for exec.exit of %s; output so far:\n%q", execID, h.output(execID))
	}
	return protocol.ExecExitNotification{}
}

func TestExecResizeUnknownExec(t *testing.T) {
	h := newExecHarness(t)
	err := h.call(protocol.MethodExecResize, protocol.ExecResizeRequest{ExecID: "exec-nope", Rows: 10, Cols: 10}, nil)
	if rpcErr := protocol.AsRPCError(err); rpcErr == nil || rpcErr.Errno != protocol.ErrnoNOENT {
		t.Fatalf("expected ENOENT for unknown exec, got %v", err)
	}
}

func TestExecPTYLinuxTTYResizeAndANSI(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux /dev/ptmx test")
	}
	if _, err := os.Stat("/dev/ptmx"); err != nil {
		t.Skip("no /dev/ptmx")
	}
	h := newExecHarness(t)
	if !h.caps.SupportsPTY {
		t.Fatalf("expected supports_pty capability on Linux")
	}

	script := `test -t 0 && test -t 1 && test -t 2 && echo IS_TTY; echo "TERM=$TERM"; ` +
		`echo "S1=$(stty size)"; read a; echo "S2=$(stty size)"; read b; echo "S3=$(stty size)"; ` +
		`printf '\033[32m\342\234\223\033[0m done\n'`
	resp := h.start(protocol.ExecStartRequest{
		Command: script,
		Cwd:     "/",
		PTY:     &protocol.PTYOptions{Rows: 30, Cols: 100, Term: "xterm-256color"},
	})
	if !resp.PTY {
		t.Fatalf("expected pty=true in exec.start response, got %+v", resp)
	}
	h.waitOutput(resp.ExecID, "S1=30 100", 10*time.Second)

	// RPC form of exec.resize.
	var ok map[string]bool
	if err := h.call(protocol.MethodExecResize, protocol.ExecResizeRequest{ExecID: resp.ExecID, Rows: 45, Cols: 132}, &ok); err != nil || !ok["ok"] {
		t.Fatalf("exec.resize rpc: %v %v", ok, err)
	}
	if err := h.call(protocol.MethodExecStdin, protocol.ExecStdinRequest{ExecID: resp.ExecID, Data: []byte("go\r")}, nil); err != nil {
		t.Fatalf("exec.stdin: %v", err)
	}
	h.waitOutput(resp.ExecID, "S2=45 132", 10*time.Second)

	// Fire-and-forget notification form; notifications and requests are dispatched independently, so let it land.
	if err := h.client.Notify(context.Background(), h.sid, protocol.MethodExecResize, protocol.ExecResizeRequest{ExecID: resp.ExecID, Rows: 50, Cols: 140}); err != nil {
		t.Fatalf("exec.resize notify: %v", err)
	}
	time.Sleep(300 * time.Millisecond)
	if err := h.call(protocol.MethodExecStdin, protocol.ExecStdinRequest{ExecID: resp.ExecID, Data: []byte("\r")}, nil); err != nil {
		t.Fatalf("exec.stdin: %v", err)
	}
	h.waitOutput(resp.ExecID, "S3=50 140", 10*time.Second)

	ex := h.waitExit(resp.ExecID, 10*time.Second)
	out := h.output(resp.ExecID)
	if ex.ExitCode != 0 {
		t.Fatalf("exit code %d, output %q", ex.ExitCode, out)
	}
	for _, want := range []string{"IS_TTY", "TERM=xterm-256color", "\x1b[32m✓\x1b[0m done"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in PTY output %q", want, out)
		}
	}

	// exec.resize on a pipe-mode process is rejected with EINVAL.
	pipe := h.start(protocol.ExecStartRequest{Command: "sleep 2", Cwd: "/"})
	if pipe.PTY {
		t.Fatalf("pipe-mode exec reported pty=true")
	}
	err := h.call(protocol.MethodExecResize, protocol.ExecResizeRequest{ExecID: pipe.ExecID, Rows: 10, Cols: 10}, nil)
	if rpcErr := protocol.AsRPCError(err); rpcErr == nil || rpcErr.Errno != protocol.ErrnoINVAL {
		t.Fatalf("expected EINVAL resizing pipe exec, got %v", err)
	}
	_ = h.call(protocol.MethodExecSignal, protocol.ExecSignalRequest{ExecID: pipe.ExecID, Signal: "SIGKILL", Tree: true}, nil)
}

func TestExecPTYLinuxSignalTreeAndInterrupt(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux /dev/ptmx test")
	}
	if _, err := os.Stat("/dev/ptmx"); err != nil {
		t.Skip("no /dev/ptmx")
	}
	h := newExecHarness(t)

	// Ctrl-C typed into the PTY must reach the foreground job through the line discipline (ISIG).
	resp := h.start(protocol.ExecStartRequest{
		Command: `trap 'echo GOT_SIGINT; exit 7' INT; echo READY; while :; do sleep 0.1; done`,
		Cwd:     "/",
		PTY:     &protocol.PTYOptions{Rows: 24, Cols: 80},
	})
	h.waitOutput(resp.ExecID, "READY", 10*time.Second)
	if err := h.call(protocol.MethodExecStdin, protocol.ExecStdinRequest{ExecID: resp.ExecID, Data: []byte{0x03}}, nil); err != nil {
		t.Fatalf("exec.stdin ^C: %v", err)
	}
	if ex := h.waitExit(resp.ExecID, 5*time.Second); ex.ExitCode != 7 {
		t.Fatalf("expected trap exit 7, got %d (%q)", ex.ExitCode, h.output(resp.ExecID))
	}

	// exec.signal tree kills the PTY session (Setsid makes the child its own process group).
	resp = h.start(protocol.ExecStartRequest{
		Command: `sleep 30 & echo READY; wait`,
		Cwd:     "/",
		PTY:     &protocol.PTYOptions{Rows: 24, Cols: 80},
	})
	h.waitOutput(resp.ExecID, "READY", 10*time.Second)
	if err := h.call(protocol.MethodExecSignal, protocol.ExecSignalRequest{ExecID: resp.ExecID, Signal: "SIGKILL", Tree: true}, nil); err != nil {
		t.Fatalf("exec.signal: %v", err)
	}
	h.waitExit(resp.ExecID, 5*time.Second)
}
