package audit

import (
	"fmt"
	"os/exec"
	"strings"
)

type AuditSummaryRow struct {
	Category      string
	Operation     string
	Result        string
	TotalCalls    int64
	TotalBytes    int64
	DeniedCalls   int64
	ErrorCalls    int64
	AvgDurationMs float64
	MaxDurationMs int64
}

type AuditSummary struct {
	TotalEvents   int64
	TotalBytes    int64
	DeniedTotal   int64
	ErrorTotal    int64
	ByOperation   []AuditSummaryRow
	RedactedCount int64
}

func (l *Logger) Summarize() (AuditSummary, error) {
	var out AuditSummary
	row := l.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(bytes),0),
		COALESCE(SUM(CASE WHEN result='denied' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN result='error' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN path LIKE '%[REDACTED]%' OR command LIKE '%[REDACTED]%' OR error LIKE '%[REDACTED]%' OR detail LIKE '%[REDACTED]%' THEN 1 ELSE 0 END),0)
		FROM audit_events`)
	if err := row.Scan(&out.TotalEvents, &out.TotalBytes, &out.DeniedTotal, &out.ErrorTotal, &out.RedactedCount); err != nil {
		return out, err
	}

	rows, err := l.db.Query(`
SELECT category, operation, result,
       COUNT(*) AS total_calls,
       COALESCE(SUM(bytes),0),
       COALESCE(SUM(CASE WHEN result='denied' THEN 1 ELSE 0 END),0),
       COALESCE(SUM(CASE WHEN result='error' THEN 1 ELSE 0 END),0),
       COALESCE(AVG(duration_ms),0),
       COALESCE(MAX(duration_ms),0)
FROM audit_events
GROUP BY category, operation, result
ORDER BY category, operation, result`)
	if err != nil {
		return out, err
	}
	defer rows.Close()

	for rows.Next() {
		var r AuditSummaryRow
		if err := rows.Scan(&r.Category, &r.Operation, &r.Result, &r.TotalCalls,
			&r.TotalBytes, &r.DeniedCalls, &r.ErrorCalls, &r.AvgDurationMs, &r.MaxDurationMs); err != nil {
			return out, err
		}
		out.ByOperation = append(out.ByOperation, r)
	}
	return out, rows.Err()
}

func FormatSummaryTable(s AuditSummary) string {
	var b strings.Builder
	fmt.Fprintf(&b, "audit_events=%d total_bytes=%d denied=%d errors=%d redacted_hits=%d\n\n",
		s.TotalEvents, s.TotalBytes, s.DeniedTotal, s.ErrorTotal, s.RedactedCount)
	if len(s.ByOperation) == 0 {
		return b.String()
	}
	fmt.Fprintf(&b, "%-8s %-22s %-8s %8s %12s %8s %8s %8s %8s\n",
		"category", "operation", "result", "calls", "bytes", "denied", "errors", "avg_ms", "max_ms")
	for _, r := range s.ByOperation {
		fmt.Fprintf(&b, "%-8s %-22s %-8s %8d %12d %8d %8d %8.1f %8d\n",
			r.Category, r.Operation, r.Result, r.TotalCalls, r.TotalBytes,
			r.DeniedCalls, r.ErrorCalls, r.AvgDurationMs, r.MaxDurationMs)
	}
	return b.String()
}

// RunDuckDBCLI materializes audit_events and analytical views in a native .duckdb file.
func RunDuckDBCLI(duckdbBin, jsonlPath, duckdbOut string) error {
	if duckdbBin == "" {
		duckdbBin = "duckdb"
	}
	cmd := exec.Command(duckdbBin, duckdbOut)
	cmd.Stdin = strings.NewReader(DuckDBAnalyticsSQL(jsonlPath))
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("duckdb %s: %w: %s", duckdbOut, err, strings.TrimSpace(string(out)))
	}
	return nil
}
