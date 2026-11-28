package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/devlink123/fuse-box/internal/agent"
	"github.com/devlink123/fuse-box/internal/audit"
	"github.com/devlink123/fuse-box/internal/pathmap"
	"github.com/devlink123/fuse-box/internal/policy"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "audit-export" {
		runAuditExport(os.Args[2:])
		return
	}

	args := os.Args[1:]
	if len(args) > 0 && args[0] == "serve" {
		args = args[1:]
	}

	fs := flag.NewFlagSet("fusebox-agent", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:8765", "Address to listen on (bind tunnel/Tailscale IP only)")
	root := fs.String("root", ".", "Host project root directory mapped to /workspace")
	token := fs.String("token", os.Getenv("FUSEBOX_TOKEN"), "Shared tunnel Bearer authentication token")
	policyFile := fs.String("policy", "", "Optional YAML policy configuration file")
	auditDB := fs.String("audit-db", "", "Optional SQLite file path for real-time operation audit log")
	winSem := fs.Bool("windows-semantics", false, "Force Windows NTFS path/case/reserved-name rules even on POSIX hosts")
	readOnly := fs.Bool("read-only", false, "Serve workspace in read-only mode")
	filterSys := fs.Bool("filter-system-files", true, "Hide desktop.ini and Thumbs.db from directory listings")
	simRTT := fs.Duration("simulated-rtt", 0, "Artificial round-trip latency for relay testing (e.g. 100ms)")
	var af approvalFlags
	fs.StringVar(&af.Mode, "approval-mode", "auto",
		"Approval channel for RequireApproval operations (hardware flash, delete): deny|tty|webhook|desktop|command|auto. "+
			"auto = webhook (if URL set) > --approval-command (if set) > interactive terminal (only if stdin is a TTY) > deny; "+
			"non-interactive invocations never block and deny")
	fs.DurationVar(&af.Timeout, "approval-timeout", policy.DefaultApprovalTimeout, "Per-prompt approval timeout; expiry denies")
	fs.StringVar(&af.WebhookURL, "approval-webhook-url", "", "HTTP(S) endpoint receiving approval requests (env FUSEBOX_APPROVAL_WEBHOOK_URL)")
	fs.StringVar(&af.WebhookToken, "approval-webhook-token", "", "Bearer token sent to the approval webhook (env FUSEBOX_APPROVAL_WEBHOOK_TOKEN)")
	fs.StringVar(&af.WebhookSecret, "approval-webhook-secret", "", "HMAC-SHA256 secret for the X-Fusebox-Signature header (env FUSEBOX_APPROVAL_WEBHOOK_SECRET)")
	fs.StringVar(&af.Command, "approval-command", "", "Custom approval helper executable (JSON on stdin + FUSEBOX_APPROVAL_* env; exit 0 = approve); never run via a shell")
	_ = fs.Parse(args)

	pmCfg := pathmap.DefaultHostConfig(*root)
	if *winSem {
		pmCfg.WindowsSemantics = true
		pmCfg.CaseSensitive = false
	}
	pmCfg.ReadOnly = *readOnly

	mapper, err := pathmap.NewMapper(pmCfg)
	if err != nil {
		log.Fatalf("path mapper init failed: %v", err)
	}

	polCfg := policy.DefaultConfig()
	if *policyFile != "" {
		loaded, lErr := policy.LoadFile(*policyFile)
		if lErr != nil {
			log.Fatalf("load policy %s: %v", *policyFile, lErr)
		}
		polCfg = loaded
	}
	if polCfg.HostRoot == "" {
		polCfg.HostRoot = mapper.HostRoot()
	}
	if polCfg.WorkspacePrefix == "" {
		polCfg.WorkspacePrefix = mapper.WorkspacePrefix()
	}
	if !mapper.CaseSensitive() || mapper.WindowsSemantics() {
		polCfg.CaseInsensitivePaths = true
	}
	approver := setupApprover(af, mapper)
	defer approver.Close()
	polEngine := policy.NewEngine(polCfg, approver.Func())

	var auditor agent.AuditRecorder
	var sqliteLogger *audit.Logger
	if *auditDB != "" {
		sqliteLogger, err = audit.Open(*auditDB)
		if err != nil {
			log.Fatalf("open sqlite audit log %s: %v", *auditDB, err)
		}
		defer sqliteLogger.Close()
		auditor = sqliteLogger
	}

	ag, err := agent.New(agent.Config{
		ListenAddr:        *listen,
		AuthToken:         *token,
		Mapper:            mapper,
		Policy:            polEngine,
		Auditor:           auditor,
		FilterSystemFiles: *filterSys,
		EnableWatcher:     true,
		SimulatedRTT:      *simRTT,
	})
	if err != nil {
		log.Fatalf("agent init failed: %v", err)
	}
	addr, err := ag.Start()
	if err != nil {
		log.Fatalf("agent listen failed: %v", err)
	}
	log.Printf("fusebox-agent listening on ws://%s/v1/tunnel (root=%s, windows_semantics=%v)", addr, mapper.HostRoot(), mapper.WindowsSemantics())

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Printf("shutting down fusebox-agent...")
	_ = ag.Close()
	time.Sleep(50 * time.Millisecond)
}

func runAuditExport(args []string) {
	fs := flag.NewFlagSet("fusebox-agent audit-export", flag.ExitOnError)
	auditDB := fs.String("audit-db", "fusebox-audit.db", "SQLite audit database file")
	outPath := fs.String("out", "fusebox-audit.jsonl", "Output JSONL file for DuckDB analytics")
	printSQL := fs.Bool("print-duckdb-sql", true, "Print starter DuckDB analytics SQL")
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
	if *printSQL {
		fmt.Printf("\n--- DuckDB Analytics SQL ---\n%s", audit.DuckDBAnalyticsSQL(*outPath))
	}
}
