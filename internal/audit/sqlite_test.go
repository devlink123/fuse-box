package audit

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devlink123/fuse-box/internal/agent"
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
