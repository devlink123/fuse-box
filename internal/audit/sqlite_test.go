package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devlink123/fuse-box/internal/agent"
	"github.com/devlink123/fuse-box/internal/pathmap"
	"github.com/devlink123/fuse-box/internal/policy"
	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/devlink123/fuse-box/internal/transport"
)

func TestSQLiteAuditSecretScrubbingAndDuckDBExport(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "audit.db")
	logger, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open sqlite: %v", err)
	}
	defer logger.Close()

	rawPath := `/hooks/deploy?access_token=querysecrettok999&env=prod/API_SECRET=pathsecretval888/backup_ghp_1234567890abcdefghijklmnop.json`
	rawCmd := `GITHUB_TOKEN=ghp_1234567890abcdefghijklmnop curl -H "Authorization: Bearer supersecretjwtvalue123" https://alice:hunter2@internal.corp/api`
	logger.Record(agent.AuditEvent{
		Timestamp:  time.Now(),
		SessionID:  "sess-audit-1",
		DeviceID:   "pc-win11",
		Category:   "exec",
		Operation:  "exec.complete",
		Path:       rawPath,
		Command:    rawCmd,
		Result:     "ok",
		DurationMs: 85,
	})

	rows, err := logger.QueryRecent("sess-audit-1", 10)
	if err != nil {
		t.Fatalf("QueryRecent: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("expected 1 audit row, got %d", len(rows))
	}

	scrubbed := rows[0].Command
	for _, leaked := range []string{"ghp_1234567890abcdefghijklmnop", "supersecretjwtvalue123", "hunter2"} {
		if strings.Contains(scrubbed, leaked) {
			t.Fatalf("secret %q leaked into SQLite audit command: %s", leaked, scrubbed)
		}
	}
	if !strings.Contains(scrubbed, "GITHUB_TOKEN=[REDACTED]") {
		t.Fatalf("expected variable name preserved with [REDACTED], got: %s", scrubbed)
	}

	scrubbedPath := rows[0].Path
	for _, leaked := range []string{"querysecrettok999", "pathsecretval888", "ghp_1234567890abcdefghijklmnop"} {
		if strings.Contains(scrubbedPath, leaked) {
			t.Fatalf("secret %q leaked into SQLite audit path: %s", leaked, scrubbedPath)
		}
	}
	for _, preserved := range []string{"access_token=[REDACTED]&env=prod", "API_SECRET=[REDACTED]/backup_[REDACTED].json"} {
		if !strings.Contains(scrubbedPath, preserved) {
			t.Fatalf("expected scrubbed path structure %q, got: %s", preserved, scrubbedPath)
		}
	}

	var jsonl bytes.Buffer
	n, err := logger.ExportJSONL(&jsonl)
	if err != nil || n != 1 {
		t.Fatalf("ExportJSONL: n=%d, err=%v", n, err)
	}
	if !strings.Contains(jsonl.String(), `"session_id":"sess-audit-1"`) {
		t.Fatalf("unexpected JSONL export: %s", jsonl.String())
	}
	sqlScript := DuckDBAnalyticsSQL("/tmp/audit.jsonl")
	if !strings.Contains(sqlScript, "read_json_auto('/tmp/audit.jsonl')") {
		t.Fatalf("unexpected DuckDB SQL: %s", sqlScript)
	}
}

func TestAgentAuditNormalizesLiteralHostRootInCommandColumn(t *testing.T) {
	hostRoot := filepath.Join(t.TempDir(), "HostSecretProjectRoot")
	if err := os.MkdirAll(filepath.Join(hostRoot, "src"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostRoot, "src", "info.txt"), []byte("ok\n"), 0644); err != nil {
		t.Fatal(err)
	}

	mapper, err := pathmap.NewMapper(pathmap.Config{
		WorkspacePrefix:  "/workspace",
		HostRoot:         hostRoot,
		WindowsSemantics: true,
		CaseSensitive:    false,
	})
	if err != nil {
		t.Fatal(err)
	}

	polCfg := policy.DefaultConfig()
	polCfg.HostRoot = mapper.HostRoot()
	polCfg.WorkspacePrefix = mapper.WorkspacePrefix()
	polCfg.CaseInsensitivePaths = true
	polEngine := policy.NewEngine(polCfg, nil)

	logger, err := Open(filepath.Join(t.TempDir(), "host_norm_audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()

	ag, err := agent.New(agent.Config{
		ListenAddr: "127.0.0.1:0",
		AuthToken:  "norm-tok",
		Mapper:     mapper,
		Policy:     polEngine,
		Auditor:    logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := ag.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	exitCh := make(chan protocol.ExecExitNotification, 4)
	client := transport.NewClient(transport.ClientConfig{
		URL:       "ws://" + addr + protocol.TunnelPath,
		AuthToken: "norm-tok",
		NotificationHandler: func(env *protocol.Envelope) {
			if env.Method == protocol.MethodExecExit {
				var ex protocol.ExecExitNotification
				if json.Unmarshal(env.Params, &ex) == nil {
					exitCh <- ex
				}
			}
		},
	})
	if err := client.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	// 1. Allowed command containing literal mixed-case hostRoot path.
	mixedCaseRoot := strings.ToLower(hostRoot)
	var startResp protocol.ExecStartResponse
	if err := client.Call(context.Background(), "sess-norm", "", protocol.MethodExecStart, protocol.ExecStartRequest{
		Command: "cat " + mixedCaseRoot + "/src/info.txt",
		Cwd:     "/",
	}, &startResp); err != nil {
		t.Fatalf("exec.start allowed command: %v", err)
	}
	select {
	case <-exitCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for exec.exit")
	}

	// 2. Policy-denied command containing literal hostRoot path.
	_ = client.Call(context.Background(), "sess-norm", "", protocol.MethodExecStart, protocol.ExecStartRequest{
		Command: "node -p " + hostRoot + "/src/info.txt",
		Cwd:     "/",
	}, nil)

	rows, err := logger.QueryRecent("sess-norm", 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) < 2 {
		t.Fatalf("expected >= 2 audit rows, got %d", len(rows))
	}
	var sawCatNormalized, sawNodeNormalized bool
	for _, r := range rows {
		if strings.Contains(strings.ToLower(r.Command), "hostsecretprojectroot") || strings.Contains(strings.ToLower(r.Error), "hostsecretprojectroot") {
			t.Fatalf("host root leaked into SQLite audit row: %+v", r)
		}
		if r.Command == "cat /workspace/src/info.txt" {
			sawCatNormalized = true
		}
		if r.Command == "node -p /workspace/src/info.txt" && r.Result == "denied" {
			sawNodeNormalized = true
		}
	}
	if !sawCatNormalized || !sawNodeNormalized {
		t.Fatalf("expected normalized /workspace commands in audit rows (cat=%v, node=%v): %+v", sawCatNormalized, sawNodeNormalized, rows)
	}
}
