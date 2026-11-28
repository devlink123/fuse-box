package policy

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devlink123/fuse-box/internal/protocol"
)

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

type syncBuf struct {
	mu      sync.Mutex
	b       bytes.Buffer
	onWrite func(string)
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.onWrite != nil {
		s.onWrite(string(p))
	}
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func assertNoneOf(t *testing.T, label, haystack string, forbidden ...string) {
	t.Helper()
	for _, f := range forbidden {
		if strings.Contains(strings.ToLower(haystack), strings.ToLower(f)) {
			t.Fatalf("%s leaked %q:\n%s", label, f, haystack)
		}
	}
}

func hostCfg(hostRoot string, ci bool) Config {
	cfg := DefaultConfig()
	cfg.HostRoot = hostRoot
	cfg.WorkspacePrefix = "/workspace"
	cfg.CaseInsensitivePaths = ci
	cfg.RequireDeleteAppr = true
	return cfg
}

const (
	posixRoot = "/srv/users/alice/proj"
	winRoot   = `D:\Projects\Scope`
)

var leakySecrets = []string{
	"sk-abcdefghijklmnopqrstuvwxyz123456",
	"ghp_abcdefghijklmnopqrstuvwxyz0123456789",
	"AKIAIOSFODNN7EXAMPLE",
	"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	"supersecretvalue",
	"hunter2pw",
	"tok_abcdef123456",
	"Bearer abcdefgh12345678",
	"abcdefgh12345678",
}

func hardwareCommands(root string) []struct{ cmd, exe string } {
	return []struct{ cmd, exe string }{
		{
			cmd: `openocd -f ` + root + `/board.cfg -c "program ` + root + `/fw.elf verify reset exit" API_KEY=sk-abcdefghijklmnopqrstuvwxyz123456`,
			exe: "openocd",
		},
		{
			cmd: `esptool.py --port /dev/ttyUSB0 write_flash 0x0 ` + root + `/fw.bin TOKEN=supersecretvalue AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY AKIAIOSFODNN7EXAMPLE`,
			exe: "esptool.py",
		},
		{
			cmd: `dfu-util -a 0 -s 0x08000000:mass-erase:leave -D ` + root + `/fw.bin --url https://u:hunter2pw@example.com/x?token=tok_abcdef123456 ghp_abcdefghijklmnopqrstuvwxyz0123456789 PASSWORD=hunter2pw Authorization: Bearer abcdefgh12345678`,
			exe: "dfu-util",
		},
	}
}

// ---------------------------------------------------------------------------
// ScrubSecrets / labels / display sanitization
// ---------------------------------------------------------------------------

func TestScrubSecretsRedactsKnownShapes(t *testing.T) {
	cases := map[string]string{
		"Authorization: Bearer abcdefgh12345678":                         "abcdefgh12345678",
		"curl -H 'authorization: bearer abcdefgh12345678'":               "abcdefgh12345678",
		"git push https://x:ghp_abcdefghijklmnopqrstuvwxyz0123":          "ghp_abcdefghijklmnopqrstuvwxyz0123",
		"AKIAIOSFODNN7EXAMPLE":                                           "AKIAIOSFODNN7EXAMPLE",
		"https://x.test/a?token=tok_abcdef123456&b=1":                    "tok_abcdef123456",
		"PASSWORD=hunter2pw run":                                         "hunter2pw",
		"SECRET=topsecretvalue":                                          "topsecretvalue",
		"API_KEY=abc12345":                                               "abc12345",
		"AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY": "bPxRfiCYEXAMPLEKEY",
		"https://user:p4ssw0rd@host.test/repo":                           "p4ssw0rd",
	}
	for in, secret := range cases {
		out := ScrubSecrets(in)
		if strings.Contains(out, secret) {
			t.Errorf("ScrubSecrets(%q) = %q still contains %q", in, out, secret)
		}
		if !strings.Contains(out, "[REDACTED]") {
			t.Errorf("ScrubSecrets(%q) = %q missing marker", in, out)
		}
	}
	if got := ScrubSecrets("go test ./..."); got != "go test ./..." {
		t.Fatalf("benign text modified: %q", got)
	}
}

func TestRuleLabels(t *testing.T) {
	if got := ruleLabel("hardware_flash_or_reset", "FOO=1 env openocd -c program", nil); got != "hardware_flash: openocd" {
		t.Fatalf("got %q", got)
	}
	if got := ruleLabel("hardware_flash_or_reset", "ignored", []string{"/usr/bin/esptool.py", "write_flash"}); got != "hardware_flash: esptool.py" {
		t.Fatalf("got %q", got)
	}
	if got := ruleLabel("delete", "/workspace/a", nil); got != "delete_approval" {
		t.Fatalf("got %q", got)
	}
	if got := ruleLabel("template:dfu-util", "dfu-util -D x", nil); got != "template_approval: dfu-util (dfu-util)" {
		t.Fatalf("got %q", got)
	}
}

func TestSanitizeDisplayStripsEscapesAndBidi(t *testing.T) {
	got := sanitizeDisplay("ok\x1b[2J\x07\u202eevil\nline2\r")
	assertNoneOf(t, "display", got, "\x1b", "\x07", "\u202e")
	if !strings.Contains(got, `\n`) {
		t.Fatalf("newline should be rendered visibly: %q", got)
	}
}

// ---------------------------------------------------------------------------
// TerminalApprover
// ---------------------------------------------------------------------------

func TestTerminalApproverAnswers(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		want    bool
		wantErr error
	}{
		{"y", "y\n", true, nil},
		{"yes", "yes\n", true, nil},
		{"YES", "YES\n", true, nil},
		{"padded crlf", "  Y \r\n", true, nil},
		{"no newline at EOF", "y", true, nil},
		{"N", "N\n", false, nil},
		{"empty newline", "\n", false, nil},
		{"garbage", "maybe\n", false, nil},
		{"yy", "yy\n", false, nil},
		{"EOF", "", false, ErrApprovalEOF},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := &syncBuf{}
			a := NewTerminalApprover(strings.NewReader(tc.input), out, time.Second, nil)
			got, err := a.Approve(context.Background(), "s1", "hardware_flash_or_reset", "openocd -c program")
			if got != tc.want {
				t.Fatalf("approved=%v want %v (err=%v)", got, tc.want, err)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err=%v want %v", err, tc.wantErr)
			}
			if !strings.Contains(out.String(), "[y/N]") {
				t.Fatalf("prompt missing [y/N]: %q", out.String())
			}
		})
	}
}

func TestTerminalApproverTimeoutAndCancel(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	defer pr.Close()

	a := NewTerminalApprover(pr, &syncBuf{}, 50*time.Millisecond, nil)
	start := time.Now()
	ok, err := a.Approve(context.Background(), "s1", "delete", "/workspace/x")
	if ok || !errors.Is(err, ErrApprovalTimeout) {
		t.Fatalf("expected timeout deny, got ok=%v err=%v", ok, err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("timeout took too long")
	}

	b := NewTerminalApprover(pr, &syncBuf{}, 10*time.Second, nil)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(30 * time.Millisecond); cancel() }()
	start = time.Now()
	ok, err = b.Approve(ctx, "s1", "delete", "/workspace/x")
	if ok || !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancel deny, got ok=%v err=%v", ok, err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("cancel took too long")
	}
}

func TestTerminalApproverStaleAnswerNeverApprovesLaterPrompt(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	defer pr.Close()
	a := NewTerminalApprover(pr, &syncBuf{}, 30*time.Millisecond, nil)

	// Prompt 1 times out; its read stays pending.
	if ok, err := a.Approve(context.Background(), "s1", "delete", "/workspace/a"); ok || err == nil {
		t.Fatalf("prompt 1 should time out, got ok=%v err=%v", ok, err)
	}
	// Operator answers "y" after prompt 1 expired and before prompt 2 is shown.
	if _, err := pw.Write([]byte("y\n")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)

	// Prompt 2 must NOT consume that stale "y".
	a.Timeout = 100 * time.Millisecond
	if ok, _ := a.Approve(context.Background(), "s2", "delete", "/workspace/b"); ok {
		t.Fatalf("stale answer approved a different operation")
	}

	// Prompt 3: a fresh answer after the prompt is displayed is honored.
	a.Timeout = 3 * time.Second
	go func() { time.Sleep(50 * time.Millisecond); _, _ = pw.Write([]byte("y\n")) }()
	if ok, err := a.Approve(context.Background(), "s3", "delete", "/workspace/c"); !ok || err != nil {
		t.Fatalf("fresh answer should approve, got ok=%v err=%v", ok, err)
	}
}

func TestTerminalApproverCancelWhileQueued(t *testing.T) {
	pr, pw := io.Pipe()
	defer pr.Close()
	a := NewTerminalApprover(pr, &syncBuf{}, 10*time.Second, nil)

	first := make(chan struct{})
	go func() {
		defer close(first)
		_, _ = a.Approve(context.Background(), "s1", "delete", "/workspace/a")
	}()
	time.Sleep(50 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	start := time.Now()
	ok, err := a.Approve(ctx, "s2", "delete", "/workspace/b")
	if ok || err == nil {
		t.Fatalf("queued prompt must deny on ctx expiry, got ok=%v err=%v", ok, err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("queued prompt did not honor ctx")
	}
	_ = pw.Close() // EOF unblocks the first prompt
	<-first
}

func TestTerminalApproverSerializesConcurrentPrompts(t *testing.T) {
	var mu sync.Mutex
	active, maxActive, prompts := 0, 0, 0
	out := &syncBuf{onWrite: func(s string) {
		mu.Lock()
		defer mu.Unlock()
		if strings.Contains(s, "approval required") {
			active++
			prompts++
			if active > maxActive {
				maxActive = active
			}
		}
		if strings.Contains(s, "[fusebox] approved") || strings.Contains(s, "[fusebox] denied") ||
			strings.Contains(s, "timed out") || strings.Contains(s, "closed") {
			active--
		}
	}}
	a := NewTerminalApprover(strings.NewReader("y\nn\ny\ny\nn\n"), out, 2*time.Second, nil)

	var wg sync.WaitGroup
	var approved, denied int32
	var cmu sync.Mutex
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ok, err := a.Approve(context.Background(), fmt.Sprintf("s%d", i), "hardware_flash_or_reset", "esptool.py write_flash 0 fw.bin")
			if err != nil {
				t.Errorf("unexpected err: %v", err)
			}
			cmu.Lock()
			if ok {
				approved++
			} else {
				denied++
			}
			cmu.Unlock()
		}(i)
	}
	wg.Wait()
	if maxActive != 1 {
		t.Fatalf("prompts interleaved: max concurrently displayed = %d\n%s", maxActive, out.String())
	}
	if prompts != 5 || approved != 3 || denied != 2 {
		t.Fatalf("prompts=%d approved=%d denied=%d", prompts, approved, denied)
	}
}

func TestTerminalApproverEngineScrubsHostPathsAndSecrets(t *testing.T) {
	for _, tc := range []struct {
		name  string
		root  string
		ci    bool
		cwd   string
		lower bool
	}{
		{"posix", posixRoot, false, posixRoot + "/fw", false},
		{"windows", winRoot, true, `D:\Projects\Scope\fw`, false},
	} {
		for _, hw := range hardwareCommands(tc.root) {
			t.Run(tc.name+"/"+hw.exe, func(t *testing.T) {
				cmd := hw.cmd
				if tc.name == "windows" {
					cmd = strings.ReplaceAll(cmd, tc.root+"/", `d:\projects\scope\`)
				}
				out := &syncBuf{}
				term := NewTerminalApprover(strings.NewReader("y\n"), out, time.Second, nil)
				eng := NewEngine(hostCfg(tc.root, tc.ci), term.Approve)
				if _, err := eng.CheckExec(context.Background(), "sess-1", cmd, nil, tc.cwd); err != nil {
					t.Fatalf("approved exec failed: %v", err)
				}
				text := out.String()
				assertNoneOf(t, "terminal prompt", text, append([]string{"alice", "Projects", "projects"}, leakySecrets...)...)
				assertNoneOf(t, "terminal prompt", text, `d:\`, "/srv/")
				for _, want := range []string{"Session : sess-1", "Rule    : hardware_flash: " + hw.exe, "Cwd     : /workspace/fw", "/workspace", "[y/N]"} {
					if !strings.Contains(text, want) {
						t.Fatalf("prompt missing %q:\n%s", want, text)
					}
				}
				// Template + built-in approval for the same command must prompt exactly once.
				if n := strings.Count(text, "approval required"); n != 1 {
					t.Fatalf("expected exactly 1 prompt, got %d:\n%s", n, text)
				}
			})
		}
	}
}

func TestTerminalApproverDeleteApproval(t *testing.T) {
	out := &syncBuf{}
	term := NewTerminalApprover(strings.NewReader("n\n"), out, time.Second, nil)
	eng := NewEngine(hostCfg(posixRoot, false), term.Approve)
	err := eng.CheckDelete(context.Background(), "sess-9", posixRoot+"/build/out.bin?token=tok_abcdef123456")
	if err == nil {
		t.Fatalf("operator answered N, delete must be rejected")
	}
	if rpc := protocol.AsRPCError(err); rpc.Errno != protocol.ErrnoPERM {
		t.Fatalf("expected EPERM, got %v", rpc)
	}
	text := out.String()
	assertNoneOf(t, "delete prompt", text, "alice", "/srv/", "tok_abcdef123456")
	for _, want := range []string{"Session : sess-9", "Rule    : delete_approval", "Cwd     : /workspace", "Target  : /workspace/build/out.bin"} {
		if !strings.Contains(text, want) {
			t.Fatalf("delete prompt missing %q:\n%s", want, text)
		}
	}
}

func TestTerminalPromptCannotInjectEscapeSequences(t *testing.T) {
	out := &syncBuf{}
	term := NewTerminalApprover(strings.NewReader("n\n"), out, time.Second, nil)
	_, _ = term.Approve(context.Background(), "s\x1b[31m", "hardware_flash_or_reset", "openocd -c program \x1b[2J\x1b]0;pwn\x07 \u202e\nApprove? [y/N] y")
	assertNoneOf(t, "prompt", out.String(), "\x1b", "\x07", "\u202e")
	lines := 0
	for _, l := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(l, "Approve?") {
			lines++
		}
	}
	if lines != 1 {
		t.Fatalf("forged prompt line visible:\n%s", out.String())
	}
}

func TestNoApproverOrDenyFailsClosed(t *testing.T) {
	eng := NewEngine(hostCfg(posixRoot, false), nil)
	if _, err := eng.CheckExec(context.Background(), "s", "esptool.py write_flash 0 fw.bin", nil, "/"); err == nil {
		t.Fatalf("nil approver must deny")
	}
	a, err := NewApprover(ApprovalOptions{})
	if err != nil {
		t.Fatal(err)
	}
	eng = NewEngine(hostCfg(posixRoot, false), a.Func())
	if _, err := eng.CheckExec(context.Background(), "s", "dfu-util -D fw.bin", nil, "/"); err == nil {
		t.Fatalf("deny-mode approver must deny")
	}
	if err := eng.CheckDelete(context.Background(), "s", "/a"); err == nil {
		t.Fatalf("deny-mode approver must deny delete")
	}
}

// ---------------------------------------------------------------------------
// WebhookApprover
// ---------------------------------------------------------------------------

type capture struct {
	mu      sync.Mutex
	body    []byte
	headers http.Header
	calls   int
}

func (c *capture) handler(status int, respBody string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.body, c.headers = b, r.Header.Clone()
		c.calls++
		c.mu.Unlock()
		w.WriteHeader(status)
		_, _ = io.WriteString(w, respBody)
	}
}

func TestWebhookApproverDecisions(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		body    string
		want    bool
		wantErr bool
	}{
		{"approved", 200, `{"approved": true, "reason": "ok"}`, true, false},
		{"denied", 200, `{"approved": false, "reason": "no"}`, false, false},
		{"http 500", 500, `{"approved": true}`, false, true},
		{"http 403 with approve body", 403, `{"approved": true}`, false, true},
		{"http 204", 204, ``, false, true},
		{"malformed json", 200, `{approved: yes`, false, true},
		{"missing approved", 200, `{"reason": "x"}`, false, true},
		{"non-bool approved", 200, `{"approved": "true"}`, false, true},
		{"empty body", 200, ``, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &capture{}
			srv := httptest.NewServer(c.handler(tc.status, tc.body))
			defer srv.Close()
			w, err := NewWebhookApprover(srv.URL, "", "", time.Second, nil)
			if err != nil {
				t.Fatal(err)
			}
			got, err := w.Approve(context.Background(), "s1", "delete", "/workspace/x")
			if got != tc.want || (err != nil) != tc.wantErr {
				t.Fatalf("approved=%v err=%v; want approved=%v wantErr=%v", got, err, tc.want, tc.wantErr)
			}
		})
	}
}

func TestWebhookApproverTimeoutNetworkAndRedirectFailClosed(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}))
	defer slow.Close()
	w, _ := NewWebhookApprover(slow.URL, "", "", 100*time.Millisecond, nil)
	start := time.Now()
	ok, err := w.Approve(context.Background(), "s", "delete", "/workspace/x")
	if ok || err == nil {
		t.Fatalf("timeout must deny, got ok=%v err=%v", ok, err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("timeout not enforced")
	}

	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL + "/approve?token=tok_abcdef123456"
	dead.Close()
	w, _ = NewWebhookApprover(deadURL, "", "", time.Second, nil)
	ok, err = w.Approve(context.Background(), "s", "delete", "/workspace/x")
	if ok || err == nil {
		t.Fatalf("network error must deny")
	}
	if strings.Contains(err.Error(), "tok_abcdef123456") {
		t.Fatalf("error leaked URL secret: %v", err)
	}

	target := &capture{}
	tsrv := httptest.NewServer(target.handler(200, `{"approved": true}`))
	defer tsrv.Close()
	redir := httptest.NewServer(http.RedirectHandler(tsrv.URL, http.StatusTemporaryRedirect))
	defer redir.Close()
	w, _ = NewWebhookApprover(redir.URL, "tok", "", time.Second, nil)
	ok, _ = w.Approve(context.Background(), "s", "delete", "/workspace/x")
	if ok || target.calls != 0 {
		t.Fatalf("redirect must not be followed (ok=%v calls=%d)", ok, target.calls)
	}
}

func TestWebhookApproverRejectsInsecureCredentialsAndBadURL(t *testing.T) {
	if _, err := NewWebhookApprover("http://approvals.example.com/x", "tok", "", time.Second, nil); err == nil {
		t.Fatalf("bearer over plain http to remote host must be rejected")
	}
	if _, err := NewWebhookApprover("http://approvals.example.com/x", "", "sec", time.Second, nil); err == nil {
		t.Fatalf("hmac secret over plain http to remote host must be rejected")
	}
	if _, err := NewWebhookApprover("http://127.0.0.1:9/x", "tok", "sec", time.Second, nil); err != nil {
		t.Fatalf("loopback http should be allowed: %v", err)
	}
	if _, err := NewWebhookApprover("https://approvals.example.com/x", "tok", "sec", time.Second, nil); err != nil {
		t.Fatalf("https should be allowed: %v", err)
	}
	for _, bad := range []string{"", "ftp://x/y", "file:///etc/passwd", "not a url", "/relative"} {
		if _, err := NewWebhookApprover(bad, "", "", time.Second, nil); err == nil {
			t.Fatalf("bad URL %q accepted", bad)
		}
	}
}

func TestWebhookApproverAuthHMACAndNoLeakage(t *testing.T) {
	const token, secret = "webhook-bearer-token-123", "hmac-shared-secret"
	for _, tc := range []struct {
		name string
		root string
		ci   bool
		cwd  string
	}{
		{"posix", posixRoot, false, posixRoot + "/fw"},
		{"windows", winRoot, true, `D:\Projects\Scope\fw`},
	} {
		for _, hw := range hardwareCommands(tc.root) {
			t.Run(tc.name+"/"+hw.exe, func(t *testing.T) {
				cmd := hw.cmd
				if tc.name == "windows" {
					cmd = strings.ReplaceAll(cmd, tc.root+"/", `D:\Projects\Scope\`)
				}
				c := &capture{}
				srv := httptest.NewServer(c.handler(200, `{"approved": true}`))
				defer srv.Close()
				w, err := NewWebhookApprover(srv.URL, token, secret, time.Second, nil)
				if err != nil {
					t.Fatal(err)
				}
				eng := NewEngine(hostCfg(tc.root, tc.ci), w.Approve)
				if _, err := eng.CheckExec(context.Background(), "sess-w", cmd, nil, tc.cwd); err != nil {
					t.Fatalf("approved exec failed: %v", err)
				}
				if c.calls != 1 {
					t.Fatalf("expected a single webhook call, got %d", c.calls)
				}
				body := string(c.body)
				assertNoneOf(t, "webhook body", body, append([]string{"alice", "/srv/", `d:\\`, "projects"}, leakySecrets...)...)
				assertNoneOf(t, "webhook body", body, tc.root, strings.ReplaceAll(tc.root, `\`, `\\`))

				var p WebhookPayload
				if err := json.Unmarshal(c.body, &p); err != nil {
					t.Fatalf("payload not JSON: %v", err)
				}
				if p.SessionID != "sess-w" || p.Reason != "hardware_flash: "+hw.exe || p.Cwd != "/workspace/fw" ||
					len(p.Argv) == 0 || p.TimestampUnixMs <= 0 || !strings.Contains(p.Command, "/workspace") {
					t.Fatalf("unexpected payload: %+v", p)
				}
				for _, a := range p.Argv {
					assertNoneOf(t, "argv", a, leakySecrets...)
				}

				if got := c.headers.Get("Authorization"); got != "Bearer "+token {
					t.Fatalf("Authorization header = %q", got)
				}
				mac := hmac.New(sha256.New, []byte(secret))
				mac.Write(c.body)
				if want := "sha256=" + hex.EncodeToString(mac.Sum(nil)); c.headers.Get(SignatureHeader) != want {
					t.Fatalf("signature = %q want %q", c.headers.Get(SignatureHeader), want)
				}
				if c.headers.Get("Content-Type") != "application/json" {
					t.Fatalf("content type = %q", c.headers.Get("Content-Type"))
				}
			})
		}
	}
}

func TestWebhookApproverDeleteAndOptionalHeaders(t *testing.T) {
	c := &capture{}
	srv := httptest.NewServer(c.handler(200, `{"approved": false}`))
	defer srv.Close()
	w, _ := NewWebhookApprover(srv.URL, "", "", time.Second, nil)
	eng := NewEngine(hostCfg(posixRoot, false), w.Approve)
	if err := eng.CheckDelete(context.Background(), "s", posixRoot+"/data.bin"); err == nil {
		t.Fatalf("webhook denied delete must reject")
	}
	if c.headers.Get("Authorization") != "" || c.headers.Get(SignatureHeader) != "" {
		t.Fatalf("auth headers must be omitted when not configured: %v", c.headers)
	}
	assertNoneOf(t, "delete webhook body", string(c.body), "alice", "/srv/")
	var p WebhookPayload
	_ = json.Unmarshal(c.body, &p)
	if p.Reason != "delete_approval" || p.Command != "/workspace/data.bin" || p.Cwd != "/workspace" {
		t.Fatalf("unexpected delete payload: %+v", p)
	}
}

func TestCustomScrubberAppliesToWebhook(t *testing.T) {
	c := &capture{}
	srv := httptest.NewServer(c.handler(200, `{"approved": true}`))
	defer srv.Close()
	w, _ := NewWebhookApprover(srv.URL, "", "", time.Second, func(s string) string {
		return strings.ReplaceAll(s, "internal-hostname", "[HOST]")
	})
	_, _ = w.Approve(context.Background(), "s", "delete", "/workspace/internal-hostname/x")
	assertNoneOf(t, "body", string(c.body), "internal-hostname")
}

// ---------------------------------------------------------------------------
// CommandApprover / DesktopApprover argument safety
// ---------------------------------------------------------------------------

const maliciousCommand = "git commit -m '$(calc)' `id` \"'; Start-Process calc & <b>x</b> | cmd /c calc"

func TestApprovalHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_APPROVAL_HELPER") != "1" {
		return
	}
	if s := os.Getenv("FB_SLEEP_MS"); s != "" {
		ms, _ := strconv.Atoi(s)
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}
	stdin, _ := io.ReadAll(os.Stdin)
	if out := os.Getenv("FB_OUT"); out != "" {
		rec, _ := json.Marshal(map[string]string{
			"stdin":   string(stdin),
			"command": os.Getenv("FUSEBOX_APPROVAL_COMMAND"),
			"session": os.Getenv("FUSEBOX_APPROVAL_SESSION_ID"),
			"reason":  os.Getenv("FUSEBOX_APPROVAL_REASON"),
			"args":    strings.Join(os.Args[1:], "|"),
		})
		_ = os.WriteFile(out, rec, 0o600)
	}
	code, _ := strconv.Atoi(os.Getenv("FB_EXIT"))
	os.Exit(code)
}

func helperCommand(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf(`"%s" -test.run=^TestApprovalHelperProcess$ extra-arg`, exe)
}

func TestCommandApproverExitCodesAndInjectionSafety(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "pwned")
	evil := "esptool.py write_flash 0 fw.bin ; touch " + marker + " $(touch " + marker + ") `touch " + marker + "` && touch " + marker
	cmdline := helperCommand(t)

	for _, tc := range []struct {
		exit string
		want bool
	}{{"0", true}, {"1", false}, {"7", false}} {
		rec := filepath.Join(t.TempDir(), "rec.json")
		t.Setenv("GO_WANT_APPROVAL_HELPER", "1")
		t.Setenv("FB_OUT", rec)
		t.Setenv("FB_EXIT", tc.exit)
		a, err := NewCommandApprover(cmdline, 10*time.Second, nil)
		if err != nil {
			t.Fatal(err)
		}
		ctx := WithApprovalInfo(context.Background(), ApprovalInfo{Command: evil, Argv: []string{"esptool.py", "write_flash"}, Cwd: "/workspace/fw"})
		got, err := a.Approve(ctx, "sess-c", "hardware_flash_or_reset", evil)
		if err != nil || got != tc.want {
			t.Fatalf("exit %s: got=%v err=%v want=%v", tc.exit, got, err, tc.want)
		}
		raw, err := os.ReadFile(rec)
		if err != nil {
			t.Fatalf("helper did not run: %v", err)
		}
		var r map[string]string
		_ = json.Unmarshal(raw, &r)
		if r["command"] != evil {
			t.Fatalf("command env mutated/interpreted:\n got %q\nwant %q", r["command"], evil)
		}
		if r["args"] != "-test.run=^TestApprovalHelperProcess$|extra-arg" {
			t.Fatalf("untrusted text leaked into helper argv: %q", r["args"])
		}
		var p WebhookPayload
		if err := json.Unmarshal([]byte(r["stdin"]), &p); err != nil || p.Command != evil || p.Reason != "hardware_flash: esptool.py" || p.Cwd != "/workspace/fw" {
			t.Fatalf("bad stdin payload %q (%v)", r["stdin"], err)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("shell metacharacters were executed (marker file exists)")
	}
}

func TestCommandApproverScrubsSecretsAndFailClosed(t *testing.T) {
	rec := filepath.Join(t.TempDir(), "rec.json")
	t.Setenv("GO_WANT_APPROVAL_HELPER", "1")
	t.Setenv("FB_OUT", rec)
	t.Setenv("FB_EXIT", "0")
	a, _ := NewCommandApprover(helperCommand(t), 10*time.Second, nil)
	_, _ = a.Approve(context.Background(), "s", "hardware_flash_or_reset", "esptool.py write_flash 0 f.bin TOKEN=supersecretvalue ghp_abcdefghijklmnopqrstuvwxyz0123456789")
	raw, _ := os.ReadFile(rec)
	assertNoneOf(t, "helper input", string(raw), "supersecretvalue", "ghp_abcdefghijklmnopqrstuvwxyz0123456789")

	// Timeout kills the helper and denies.
	t.Setenv("FB_SLEEP_MS", "5000")
	short, _ := NewCommandApprover(helperCommand(t), 200*time.Millisecond, nil)
	start := time.Now()
	ok, err := short.Approve(context.Background(), "s", "delete", "/workspace/x")
	if ok || !errors.Is(err, ErrApprovalTimeout) {
		t.Fatalf("expected timeout deny, got ok=%v err=%v", ok, err)
	}
	if time.Since(start) > 4*time.Second {
		t.Fatalf("helper not terminated on timeout")
	}

	// Missing helper executable denies with an error.
	missing, _ := NewCommandApprover(filepath.Join(t.TempDir(), "does-not-exist"), time.Second, nil)
	if ok, err := missing.Approve(context.Background(), "s", "delete", "/workspace/x"); ok || err == nil {
		t.Fatalf("missing helper must deny with error, got ok=%v err=%v", ok, err)
	}
	if _, err := NewCommandApprover("   ", time.Second, nil); err == nil {
		t.Fatalf("empty command must be rejected")
	}
	if _, err := NewCommandApprover(`helper "unterminated`, time.Second, nil); err == nil {
		t.Fatalf("unterminated quote must be rejected")
	}
}

func TestSplitCommandLine(t *testing.T) {
	got, err := splitCommandLine(`/opt/my approver/run.sh --flag "two words" 'single q'`, false)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/opt/my", "approver/run.sh", "--flag", "two words", "single q"}
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("got %q", got)
	}
	got, _ = splitCommandLine(`C:\tools\approve.exe --x "C:\Program Files\y"`, true)
	if len(got) != 3 || got[0] != `C:\tools\approve.exe` || got[2] != `C:\Program Files\y` {
		t.Fatalf("windows split: %q", got)
	}
}

func fakeLook(found ...string) func(string) (string, error) {
	return func(name string) (string, error) {
		for _, f := range found {
			if f == name {
				return "/usr/bin/" + name, nil
			}
		}
		return "", errors.New("not found")
	}
}

func TestDesktopDialogsNeverInterpolateUntrustedText(t *testing.T) {
	req := buildApprovalRequest(context.Background(), composeScrubber(nil), "s1", "hardware_flash_or_reset", maliciousCommand)
	for _, bad := range []string{"$(calc)", "`id`", "Start-Process calc", "<b>"} {
		if !strings.Contains(req.Command, bad) {
			t.Fatalf("test setup: request lost %q", bad)
		}
	}
	argvHas := func(args []string, needle string) []int {
		var idx []int
		for i, a := range args {
			if strings.Contains(a, "calc") || strings.Contains(a, needle) {
				idx = append(idx, i)
			}
		}
		return idx
	}

	t.Run("windows PowerShell via environment only", func(t *testing.T) {
		d, err := buildDesktopDialog("windows", fakeLook("powershell.exe"), req, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if got := argvHas(d.Args, "Start-Process calc"); len(got) != 0 {
			t.Fatalf("untrusted text present in PowerShell argv: %q", d.Args)
		}
		if d.Args[len(d.Args)-1] != desktopPowerShellScript {
			t.Fatalf("script must be the fixed constant")
		}
		if strings.Contains(desktopPowerShellScript, "calc") || strings.Contains(strings.ToLower(desktopPowerShellScript), "invoke-expression") {
			t.Fatalf("constant script unexpectedly dynamic")
		}
		var textEnv string
		for _, e := range d.Env {
			if strings.HasPrefix(e, "FUSEBOX_APPROVAL_TEXT=") {
				textEnv = e
			}
		}
		if !strings.Contains(textEnv, "Start-Process calc") || !strings.Contains(textEnv, "hardware_flash: git") {
			t.Fatalf("dialog text missing from env var: %q", textEnv)
		}
	})

	t.Run("darwin osascript via argv handler", func(t *testing.T) {
		d, err := buildDesktopDialog("darwin", fakeLook("osascript"), req, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		scriptLines := map[string]bool{}
		for _, l := range desktopAppleScript {
			scriptLines[l] = true
			if strings.Contains(l, "calc") {
				t.Fatalf("script line contains untrusted text: %q", l)
			}
		}
		n := len(d.Args)
		for i := 0; i < n-3; i += 2 {
			if d.Args[i] != "-e" || !scriptLines[d.Args[i+1]] {
				t.Fatalf("non-constant -e script at %d: %q", i, d.Args[i:])
			}
		}
		if !strings.Contains(d.Args[n-3], "$(calc)") || strings.HasPrefix(d.Args[n-3], "-") {
			t.Fatalf("text must be a trailing positional arg: %q", d.Args[n-3])
		}
		if got := argvHas(d.Args[:n-3], "Start-Process"); len(got) != 0 {
			t.Fatalf("untrusted text inside script args")
		}
		hasHandler := false
		for _, l := range desktopAppleScript {
			if l == "on run argv" {
				hasHandler = true
			}
		}
		if !hasHandler {
			t.Fatalf("AppleScript must use `on run argv`")
		}
	})

	t.Run("linux zenity distinct argv, markup escaped", func(t *testing.T) {
		d, err := buildDesktopDialog("linux", fakeLook("zenity", "kdialog"), req, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(d.Name, "zenity") {
			t.Fatalf("expected zenity, got %s", d.Name)
		}
		hits := argvHas(d.Args, "Start-Process")
		if len(hits) != 1 || !strings.HasPrefix(d.Args[hits[0]], "--text=") {
			t.Fatalf("untrusted text must be exactly one --text= argv element: %q", d.Args)
		}
		if strings.Contains(d.Args[hits[0]], "<b>") || !strings.Contains(d.Args[hits[0]], "&lt;b&gt;") {
			t.Fatalf("markup not escaped: %q", d.Args[hits[0]])
		}
		for _, a := range d.Args {
			if a == "-c" || a == "sh" || a == "bash" {
				t.Fatalf("shell involved: %q", d.Args)
			}
		}
	})

	t.Run("linux kdialog fallback and none", func(t *testing.T) {
		d, err := buildDesktopDialog("linux", fakeLook("kdialog"), req, time.Minute)
		if err != nil || !strings.HasSuffix(d.Name, "kdialog") {
			t.Fatalf("expected kdialog, err=%v name=%s", err, d.Name)
		}
		hits := argvHas(d.Args, "Start-Process")
		if len(hits) != 1 || hits[0] != len(d.Args)-1 {
			t.Fatalf("text must be the final standalone argv: %q", d.Args)
		}
		if _, err := buildDesktopDialog("linux", fakeLook(), req, time.Minute); !errors.Is(err, ErrApprovalUnavailable) {
			t.Fatalf("expected unavailable, got %v", err)
		}
	})
}

func TestDesktopApproverFailsClosedWhenNoDialogAndUsesCustomCommand(t *testing.T) {
	d, err := NewDesktopApprover("", time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.GOOS = "linux"
	d.LookPath = fakeLook()
	if ok, err := d.Approve(context.Background(), "s", "delete", "/workspace/x"); ok || !errors.Is(err, ErrApprovalUnavailable) {
		t.Fatalf("expected fail-closed unavailable, got ok=%v err=%v", ok, err)
	}

	t.Setenv("GO_WANT_APPROVAL_HELPER", "1")
	t.Setenv("FB_EXIT", "0")
	c, err := NewDesktopApprover(helperCommand(t), 10*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := c.Approve(context.Background(), "s", "delete", "/workspace/x"); !ok || err != nil {
		t.Fatalf("custom helper exit 0 should approve: ok=%v err=%v", ok, err)
	}
}

// ---------------------------------------------------------------------------
// ChainApprover / NewApprover
// ---------------------------------------------------------------------------

func TestChainApproverSemantics(t *testing.T) {
	errFn := func(context.Context, string, string, string) (bool, error) { return false, errors.New("unavailable") }
	yes := func(context.Context, string, string, string) (bool, error) { return true, nil }
	no := func(context.Context, string, string, string) (bool, error) { return false, nil }
	ctx := context.Background()

	if ok, err := ChainApprover(errFn, yes)(ctx, "s", "k", "d"); !ok || err != nil {
		t.Fatalf("error should fall through to next approver")
	}
	if ok, _ := ChainApprover(no, yes)(ctx, "s", "k", "d"); ok {
		t.Fatalf("explicit deny is final")
	}
	if ok, _ := ChainApprover(yes, no)(ctx, "s", "k", "d"); !ok {
		t.Fatalf("explicit approve is final")
	}
	if ok, err := ChainApprover(errFn, errFn)(ctx, "s", "k", "d"); ok || err == nil {
		t.Fatalf("all errors must deny")
	}
	if ok, err := ChainApprover()(ctx, "s", "k", "d"); ok || err == nil {
		t.Fatalf("empty chain must deny")
	}
}

func TestNewApproverModes(t *testing.T) {
	if _, err := NewApprover(ApprovalOptions{Mode: "bogus"}); err == nil {
		t.Fatalf("unknown mode must error")
	}
	if _, err := NewApprover(ApprovalOptions{Mode: "webhook"}); err == nil {
		t.Fatalf("webhook without URL must error")
	}
	if _, err := NewApprover(ApprovalOptions{Mode: "command"}); err == nil {
		t.Fatalf("command without command must error")
	}

	deny, _ := NewApprover(ApprovalOptions{Mode: "deny"})
	if ok, _ := deny.Approve(context.Background(), "s", "delete", "/x"); ok || deny.Mode() != "deny" {
		t.Fatalf("deny mode approved")
	}

	out := &syncBuf{}
	tty, err := NewApprover(ApprovalOptions{Mode: "tty", Terminal: &Terminal{In: strings.NewReader("y\n"), Out: out}})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := tty.Approve(context.Background(), "s", "delete", "/workspace/x"); !ok || err != nil {
		t.Fatalf("tty mode: ok=%v err=%v", ok, err)
	}

	// auto, non-interactive, nothing configured => deterministic deny without blocking.
	auto, err := NewApprover(ApprovalOptions{Mode: "auto", Interactive: func() bool { return false }})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if ok, err := auto.Approve(context.Background(), "s", "delete", "/x"); ok || err == nil || time.Since(start) > time.Second {
		t.Fatalf("auto non-interactive must deny immediately: ok=%v err=%v", ok, err)
	}
	if auto.Mode() != "auto(deny)" {
		t.Fatalf("mode = %s", auto.Mode())
	}

	// auto prefers webhook.
	c := &capture{}
	srv := httptest.NewServer(c.handler(200, `{"approved": true}`))
	defer srv.Close()
	auto, err = NewApprover(ApprovalOptions{Mode: "auto", WebhookURL: srv.URL, Interactive: func() bool { return false }})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := auto.Approve(context.Background(), "s", "delete", "/workspace/x"); !ok || err != nil || c.calls != 1 {
		t.Fatalf("auto webhook: ok=%v err=%v calls=%d", ok, err, c.calls)
	}

	// auto: unreachable webhook falls back to the terminal; explicit webhook deny does NOT.
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()
	term := &Terminal{In: strings.NewReader("y\n"), Out: &syncBuf{}}
	auto, _ = NewApprover(ApprovalOptions{Mode: "auto", WebhookURL: deadURL, Terminal: term, Timeout: time.Second})
	if ok, err := auto.Approve(context.Background(), "s", "delete", "/workspace/x"); !ok || err != nil {
		t.Fatalf("auto fallback to tty failed: ok=%v err=%v mode=%s", ok, err, auto.Mode())
	}
	denySrv := httptest.NewServer((&capture{}).handler(200, `{"approved": false}`))
	defer denySrv.Close()
	term2 := &Terminal{In: strings.NewReader("y\n"), Out: &syncBuf{}}
	auto, _ = NewApprover(ApprovalOptions{Mode: "auto", WebhookURL: denySrv.URL, Terminal: term2, Timeout: time.Second})
	if ok, _ := auto.Approve(context.Background(), "s", "delete", "/workspace/x"); ok {
		t.Fatalf("explicit webhook denial must not fall through to tty approval")
	}
}

func TestOpenInteractiveTerminalNeverPanics(t *testing.T) {
	term, err := OpenInteractiveTerminal()
	if err != nil {
		if !errors.Is(err, ErrApprovalUnavailable) {
			t.Fatalf("unexpected error type: %v", err)
		}
		return
	}
	_ = term.Close()
}
