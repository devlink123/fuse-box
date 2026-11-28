package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devlink123/fuse-box/internal/pathmap"
	"github.com/devlink123/fuse-box/internal/policy"
)

func TestBuildApprovalOptionsEnvFallbackAndFlagPrecedence(t *testing.T) {
	env := map[string]string{
		"FUSEBOX_APPROVAL_WEBHOOK_URL":    "https://env.example/approve",
		"FUSEBOX_APPROVAL_WEBHOOK_TOKEN":  "env-token",
		"FUSEBOX_APPROVAL_WEBHOOK_SECRET": "env-secret",
	}
	getenv := func(k string) string { return env[k] }

	o := buildApprovalOptions(approvalFlags{Mode: "auto", Timeout: 5 * time.Second, Command: " helper --x "}, getenv, nil)
	if o.WebhookURL != env["FUSEBOX_APPROVAL_WEBHOOK_URL"] || o.WebhookToken != "env-token" || o.WebhookSecret != "env-secret" {
		t.Fatalf("env fallback not applied: %+v", o)
	}
	if o.Command != "helper --x" || o.Timeout != 5*time.Second || o.Mode != "auto" {
		t.Fatalf("flags not propagated: %+v", o)
	}

	o = buildApprovalOptions(approvalFlags{WebhookURL: "https://flag.example/x", WebhookToken: "flag-token"}, getenv, nil)
	if o.WebhookURL != "https://flag.example/x" || o.WebhookToken != "flag-token" {
		t.Fatalf("flags must win over env: %+v", o)
	}
	o = buildApprovalOptions(approvalFlags{}, nil, nil)
	if o.WebhookURL != "" || o.WebhookToken != "" {
		t.Fatalf("nil getenv must be safe: %+v", o)
	}
}

func TestApprovalScrubberRemovesHostRootThenSecrets(t *testing.T) {
	mapper, err := pathmap.NewMapper(pathmap.DefaultHostConfig(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	in := "esptool.py write_flash 0 " + mapper.HostRoot() + "/fw.bin TOKEN=supersecretvalue Authorization: Bearer abcdefgh12345678"
	out := approvalScrubber(mapper)(in)
	for _, leak := range []string{mapper.HostRoot(), "supersecretvalue", "abcdefgh12345678"} {
		if strings.Contains(out, leak) {
			t.Fatalf("scrubber leaked %q: %s", leak, out)
		}
	}
	if !strings.Contains(out, "/workspace/fw.bin") {
		t.Fatalf("expected workspace-relative path: %s", out)
	}
	if approvalScrubber(nil)("API_KEY=abc12345") == "API_KEY=abc12345" {
		t.Fatalf("nil mapper must still scrub secrets")
	}
}

func TestNewApproverConfigErrorsVersusUnavailable(t *testing.T) {
	if _, err := newApprover(policy.ApprovalOptions{Mode: "nonsense"}, nil); err == nil {
		t.Fatalf("unknown mode must be a configuration error")
	}
	if _, err := newApprover(policy.ApprovalOptions{Mode: "webhook", WebhookURL: "ftp://bad"}, nil); err == nil {
		t.Fatalf("bad webhook URL must be a configuration error")
	}
	if _, err := newApprover(policy.ApprovalOptions{Mode: "command"}, nil); err == nil {
		t.Fatalf("command mode without --approval-command must be a configuration error")
	}
	// Unavailable interactive channel degrades to deny (never panics / never blocks).
	var logged []string
	a, err := newApprover(policy.ApprovalOptions{Mode: "deny"}, func(f string, _ ...any) { logged = append(logged, f) })
	if err != nil || a.Mode() != "deny" {
		t.Fatalf("deny mode: %v %v", a, err)
	}
	_ = logged
}

func TestAutoModeNonInteractiveDeniesWithoutBlocking(t *testing.T) {
	if policy.StdinIsTerminal() {
		t.Skip("stdin is a terminal; auto mode would legitimately prompt")
	}
	a, err := newApprover(buildApprovalOptions(approvalFlags{Mode: "auto"}, func(string) string { return "" }, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	start := time.Now()
	ok, aerr := a.Approve(context.Background(), "s", "hardware_flash_or_reset", "openocd -c program")
	if ok || aerr == nil {
		t.Fatalf("non-interactive auto must deny, got ok=%v err=%v", ok, aerr)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("auto mode blocked in non-interactive process")
	}
}

// End-to-end through the same wiring main() uses: Mapper-driven scrubber + Engine + webhook.
func TestWebhookEndToEndNeverLeaksHostRootOrSecrets(t *testing.T) {
	mapper, err := pathmap.NewMapper(pathmap.DefaultHostConfig(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var bodies []string
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		auth = r.Header.Get("Authorization")
		mu.Unlock()
		_, _ = io.WriteString(w, `{"approved": true}`)
	}))
	defer srv.Close()

	env := map[string]string{"FUSEBOX_APPROVAL_WEBHOOK_URL": srv.URL, "FUSEBOX_APPROVAL_WEBHOOK_TOKEN": "hook-token-xyz"}
	opts := buildApprovalOptions(approvalFlags{Mode: "webhook", Timeout: 2 * time.Second}, func(k string) string { return env[k] }, approvalScrubber(mapper))
	a, err := newApprover(opts, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	polCfg := policy.DefaultConfig()
	polCfg.RequireDeleteAppr = true
	polCfg.HostRoot = mapper.HostRoot()
	polCfg.WorkspacePrefix = mapper.WorkspacePrefix()
	if !mapper.CaseSensitive() || mapper.WindowsSemantics() {
		polCfg.CaseInsensitivePaths = true
	}
	eng := policy.NewEngine(polCfg, a.Func())

	root := mapper.HostRoot()
	cmds := []string{
		`openocd -f ` + root + `/board.cfg -c "program ` + root + `/fw.elf verify reset exit" API_KEY=sk-abcdefghijklmnopqrstuvwxyz123456`,
		`esptool.py --port /dev/ttyUSB0 write_flash 0x0 ` + root + `/fw.bin PASSWORD=hunter2pw AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`,
		`dfu-util -a 0 -s 0x08000000:mass-erase:leave -D ` + root + `/fw.bin ghp_abcdefghijklmnopqrstuvwxyz0123456789 AKIAIOSFODNN7EXAMPLE`,
	}
	for _, c := range cmds {
		if _, err := eng.CheckExec(context.Background(), "sess", c, nil, root); err != nil {
			t.Fatalf("CheckExec(%q): %v", c, err)
		}
	}
	if err := eng.CheckDelete(context.Background(), "sess", root+"/old/fw.bin"); err != nil {
		t.Fatalf("CheckDelete: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 4 {
		t.Fatalf("expected 4 webhook calls, got %d", len(bodies))
	}
	if auth != "Bearer hook-token-xyz" {
		t.Fatalf("Authorization = %q", auth)
	}
	for _, b := range bodies {
		for _, leak := range []string{root, strings.ReplaceAll(root, `\`, `\\`), "sk-abcdefghijklmnopqrstuvwxyz123456", "hunter2pw",
			"wJalrXUtnFEMI", "bPxRfiCYEXAMPLEKEY", "ghp_abcdefghijklmnopqrstuvwxyz0123456789", "AKIAIOSFODNN7EXAMPLE"} {
			if strings.Contains(strings.ToLower(b), strings.ToLower(leak)) {
				t.Fatalf("webhook body leaked %q: %s", leak, b)
			}
		}
		var p policy.WebhookPayload
		if err := json.Unmarshal([]byte(b), &p); err != nil || p.SessionID != "sess" || p.Cwd == "" {
			t.Fatalf("bad payload %q: %v", b, err)
		}
	}
}
