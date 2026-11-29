package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/devlink123/fuse-box/internal/audit"
)

func runAuditExport(args []string) {
	fs := flag.NewFlagSet("fusebox-agent audit-export", flag.ExitOnError)
	auditDB := fs.String("audit-db", "fusebox-audit.db", "SQLite audit database file")
	outPath := fs.String("out", "fusebox-audit.jsonl", "Output JSONL file for DuckDB analytics")
	printSQL := fs.Bool("print-duckdb-sql", true, "Print starter DuckDB analytics SQL")
	duckdbOut := fs.String("duckdb-out", "", "Write native DuckDB database with analytical views")
	duckdbBin := fs.String("duckdb-bin", "", "DuckDB CLI binary (default: auto-detect PATH or ~/.local/bin/duckdb)")
	showSummary := fs.Bool("summary", true, "Print Summarize() table to stdout")
	_ = fs.Parse(args)

	logger, err := audit.Open(*auditDB)
	if err != nil {
		log.Fatalf("open audit db: %v", err)
	}
	defer logger.Close()

	f, err := os.Create(*outPath)
	if err != nil {
		log.Fatalf("create %s: %v", *outPath, err)
	}
	count, err := logger.ExportJSONL(f)
	_ = f.Close()
	if err != nil {
		log.Fatalf("export jsonl: %v", err)
	}
	fmt.Printf("Exported %d audit events to %s\n", count, *outPath)

	if *showSummary {
		if sum, sErr := logger.Summarize(); sErr == nil {
			fmt.Println()
			fmt.Print(audit.FormatSummaryTable(sum))
		}
	}

	if *printSQL {
		fmt.Printf("\n--- DuckDB Analytics SQL ---\n%s", audit.DuckDBAnalyticsSQL(*outPath))
	}

	if *duckdbOut != "" {
		bin := resolveDuckDBBin(*duckdbBin)
		if err := audit.RunDuckDBCLI(bin, *outPath, *duckdbOut); err != nil {
			log.Fatalf("duckdb export: %v", err)
		}
		fmt.Printf("Wrote DuckDB analytics database: %s\n", *duckdbOut)
	}
}

func resolveDuckDBBin(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if p, err := exec.LookPath("duckdb"); err == nil {
		return p
	}
	home, _ := os.UserHomeDir()
	candidate := filepath.Join(home, ".local", "bin", "duckdb")
	if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
		return candidate
	}
	return "duckdb"
}
