package audit

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/devlink123/fuse-box/internal/agent"
	_ "modernc.org/sqlite"
)

var (
	reBearerToken = regexp.MustCompile(`(?i)(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9._\-+/=]{8,}`)
	reBearerBare  = regexp.MustCompile(`(?i)(\bbearer\s+)[A-Za-z0-9._\-+/=]{8,}`)
	reKnownTokens = regexp.MustCompile(`(gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,}|sk-ant-[A-Za-z0-9_\-]{12,}|sk-[A-Za-z0-9_\-]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9\-]{10,})`)
	reURLUserInfo = regexp.MustCompile(`(https?://[^/\s:@]+:)([^@\s/]+)(@)`)
	reQuerySecret = regexp.MustCompile(`(?i)([?&](?:access_token|auth_token|id_token|refresh_token|token|api_key|apikey|secret|password|passwd|client_secret|sig|signature)=)([^&\s"'#]+)`)
	// reEnvSecretB64 covers secret-named assignments whose whole value is base64 (A-Za-z0-9+/=), e.g.
	// AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY. Anchoring on a value delimiter keeps
	// path-like values (".../backup_x.json") on the narrower reEnvSecret rule that stops at '/'.
	reEnvSecretB64 = regexp.MustCompile(`(?i)\b([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|CREDENTIAL|ACCESS_KEY)[A-Z0-9_]*\s*=\s*)[A-Za-z0-9+/=]{16,}([\s"'&?#;]|$)`)
	reEnvSecret    = regexp.MustCompile(`(?i)\b([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|CREDENTIAL|ACCESS_KEY)[A-Z0-9_]*\s*=\s*)([^\s"'&/?#;]+|"[^"]*"|'[^']*')`)
)

// ScrubSecrets redacts token/credential values while keeping variable, query, or header names visible.
func ScrubSecrets(s string) string {
	if s == "" {
		return s
	}
	s = reBearerToken.ReplaceAllString(s, "${1}[REDACTED]")
	s = reBearerBare.ReplaceAllString(s, "${1}[REDACTED]")
	s = reKnownTokens.ReplaceAllString(s, "[REDACTED]")
	s = reURLUserInfo.ReplaceAllString(s, "${1}[REDACTED]${3}")
	s = reQuerySecret.ReplaceAllString(s, "${1}[REDACTED]")
	s = reEnvSecretB64.ReplaceAllString(s, "${1}[REDACTED]${2}")
	s = reEnvSecret.ReplaceAllString(s, "${1}[REDACTED]")
	return s
}

type Row struct {
	ID        int64  `json:"id"`
	TsUnixMs  int64  `json:"ts_unix_ms"`
	TsISO     string `json:"ts_iso"`
	SessionID string `json:"session_id"`
	DeviceID  string `json:"device_id"`
	Category  string `json:"category"`
	Operation string `json:"operation"`
	// Keep empty strings/zeros in JSONL so DuckDB read_json_auto always materializes a stable schema.
	Path       string `json:"path"`
	Command    string `json:"command"`
	Result     string `json:"result"`
	DurationMs int64  `json:"duration_ms"`
	Error      string `json:"error"`
	Bytes      int64  `json:"bytes"`
	Errno      string `json:"errno"`
	Detail     string `json:"detail"`
}

// Logger persists real-time session operations into SQLite and exports JSONL for DuckDB analytics.
type Logger struct {
	db       *sql.DB
	writeMu  sync.Mutex
	insertSt *sql.Stmt
}

func Open(dbPath string) (*Logger, error) {
	if dbPath != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0755); err != nil {
			return nil, fmt.Errorf("mkdir audit dir: %w", err)
		}
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", dbPath, err)
	}
	db.SetMaxOpenConns(1)

	schema := `
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
CREATE TABLE IF NOT EXISTS audit_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_unix_ms  INTEGER NOT NULL,
    ts_iso      TEXT    NOT NULL,
    session_id  TEXT    NOT NULL,
    device_id   TEXT    NOT NULL,
    category    TEXT    NOT NULL,
    operation   TEXT    NOT NULL,
    path        TEXT    NOT NULL DEFAULT '',
    command     TEXT    NOT NULL DEFAULT '',
    result      TEXT    NOT NULL,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    error       TEXT    NOT NULL DEFAULT '',
    bytes       INTEGER NOT NULL DEFAULT 0,
    errno       TEXT    NOT NULL DEFAULT '',
    detail      TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_session_ts ON audit_events(session_id, ts_unix_ms);
CREATE INDEX IF NOT EXISTS idx_audit_cat_op ON audit_events(category, operation);
`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init audit schema: %w", err)
	}
	if err := migrateAuditSchema(db); err != nil {
		_ = db.Close()
		return nil, err
	}

	stmt, err := db.Prepare(`
INSERT INTO audit_events (
    ts_unix_ms, ts_iso, session_id, device_id, category, operation, path, command, result, duration_ms, error, bytes, errno, detail
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		_ = db.Close()
		return nil, err
	}

	return &Logger{
		db:       db,
		insertSt: stmt,
	}, nil
}

func (l *Logger) Close() error {
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	if l.insertSt != nil {
		_ = l.insertSt.Close()
	}
	if l.db != nil {
		return l.db.Close()
	}
	return nil
}

func (l *Logger) ScrubString(s string) string {
	return ScrubSecrets(s)
}

func (l *Logger) ScrubBytes(b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	return []byte(ScrubSecrets(string(b)))
}

func migrateAuditSchema(db *sql.DB) error {
	for _, ddl := range []string{
		`ALTER TABLE audit_events ADD COLUMN bytes INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE audit_events ADD COLUMN errno TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE audit_events ADD COLUMN detail TEXT NOT NULL DEFAULT ''`,
	} {
		if _, err := db.Exec(ddl); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
				continue
			}
			return fmt.Errorf("migrate audit schema: %w", err)
		}
	}
	return nil
}

func (l *Logger) Record(ev agent.AuditEvent) {
	ts := ev.Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}
	sessionClean := ScrubSecrets(ev.SessionID)
	deviceClean := ScrubSecrets(ev.DeviceID)
	pathClean := ScrubSecrets(ev.Path)
	cmdClean := ScrubSecrets(ev.Command)
	resultClean := ScrubSecrets(ev.Result)
	errClean := ScrubSecrets(ev.Error)
	detailClean := ScrubSecrets(ev.Detail)

	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	if _, err := l.insertSt.Exec(
		ts.UnixMilli(),
		ts.UTC().Format(time.RFC3339Nano),
		sessionClean,
		deviceClean,
		ev.Category,
		ev.Operation,
		pathClean,
		cmdClean,
		resultClean,
		ev.DurationMs,
		errClean,
		ev.Bytes,
		ev.Errno,
		detailClean,
	); err != nil {
		fmt.Fprintf(os.Stderr, "fusebox-audit: sqlite insert failed: %v\n", err)
	}
}

func (l *Logger) QueryRecent(sessionID string, limit int) ([]Row, error) {
	if limit <= 0 {
		limit = 100
	}
	var (
		rows *sql.Rows
		err  error
	)
	if sessionID != "" {
		rows, err = l.db.Query(`
SELECT id, ts_unix_ms, ts_iso, session_id, device_id, category, operation, path, command, result, duration_ms, error, bytes, errno, detail
FROM audit_events WHERE session_id = ? ORDER BY id DESC LIMIT ?`, sessionID, limit)
	} else {
		rows, err = l.db.Query(`
SELECT id, ts_unix_ms, ts_iso, session_id, device_id, category, operation, path, command, result, duration_ms, error, bytes, errno, detail
FROM audit_events ORDER BY id DESC LIMIT ?`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Row
	for rows.Next() {
		var r Row
		if err := rows.Scan(
			&r.ID, &r.TsUnixMs, &r.TsISO, &r.SessionID, &r.DeviceID,
			&r.Category, &r.Operation, &r.Path, &r.Command, &r.Result,
			&r.DurationMs, &r.Error, &r.Bytes, &r.Errno, &r.Detail,
		); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ExportJSONL streams audit records in newline-delimited JSON ready for DuckDB read_json_auto().
func (l *Logger) ExportJSONL(w io.Writer) (int64, error) {
	rows, err := l.db.Query(`
SELECT id, ts_unix_ms, ts_iso, session_id, device_id, category, operation, path, command, result, duration_ms, error, bytes, errno, detail
FROM audit_events ORDER BY id ASC`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	bw := bufio.NewWriter(w)
	var count int64
	for rows.Next() {
		var r Row
		if err := rows.Scan(
			&r.ID, &r.TsUnixMs, &r.TsISO, &r.SessionID, &r.DeviceID,
			&r.Category, &r.Operation, &r.Path, &r.Command, &r.Result,
			&r.DurationMs, &r.Error, &r.Bytes, &r.Errno, &r.Detail,
		); err != nil {
			return count, err
		}
		b, err := json.Marshal(r)
		if err != nil {
			return count, err
		}
		if _, err := bw.Write(b); err != nil {
			return count, err
		}
		if err := bw.WriteByte('\n'); err != nil {
			return count, err
		}
		count++
	}
	if err := bw.Flush(); err != nil {
		return count, err
	}
	return count, rows.Err()
}

// DuckDBAnalyticsSQL returns a starter DuckDB script for offline aggregation over exported JSONL.
func DuckDBAnalyticsSQL(jsonlPath string) string {
	escaped := strings.ReplaceAll(jsonlPath, "'", "''")
	return fmt.Sprintf(`CREATE OR REPLACE TABLE audit_events AS
SELECT
  id, ts_unix_ms, ts_iso, session_id, device_id, category, operation,
  COALESCE(path, '') AS path,
  COALESCE(command, '') AS command,
  result, duration_ms,
  COALESCE(error, '') AS error,
  COALESCE(bytes, 0) AS bytes,
  COALESCE(errno, '') AS errno,
  COALESCE(detail, '') AS detail
FROM read_json_auto('%s');
CREATE OR REPLACE VIEW v_api_coverage AS
SELECT category, operation,
       COUNT(*) AS total_calls,
       SUM(CASE WHEN result = 'ok' THEN 1 ELSE 0 END) AS ok_calls,
       SUM(CASE WHEN result = 'denied' THEN 1 ELSE 0 END) AS denied_calls,
       SUM(CASE WHEN result = 'error' THEN 1 ELSE 0 END) AS error_calls,
       COALESCE(SUM(bytes), 0) AS total_bytes,
       AVG(duration_ms) AS avg_ms,
       MAX(duration_ms) AS max_ms
FROM audit_events
GROUP BY category, operation;
CREATE OR REPLACE VIEW v_fs_activity AS
SELECT path, operation,
       COUNT(*) AS ops,
       SUM(bytes) AS total_bytes,
       SUM(CASE WHEN result <> 'ok' THEN 1 ELSE 0 END) AS non_ok
FROM audit_events
WHERE category = 'fs' AND path <> ''
GROUP BY path, operation
ORDER BY ops DESC;
CREATE OR REPLACE VIEW v_sys_api_activity AS
SELECT operation, path, command,
       COUNT(*) AS calls,
       COALESCE(SUM(bytes), 0) AS total_bytes,
       AVG(duration_ms) AS avg_ms
FROM audit_events
WHERE category = 'sys'
GROUP BY operation, path, command
ORDER BY calls DESC;
CREATE OR REPLACE VIEW v_security_events AS
SELECT *
FROM audit_events
WHERE result = 'denied'
   OR path LIKE '%%[REDACTED]%%'
   OR command LIKE '%%[REDACTED]%%'
   OR error LIKE '%%[REDACTED]%%'
   OR detail LIKE '%%[REDACTED]%%';
`, escaped)
}
