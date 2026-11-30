package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/devlink123/fuse-box/internal/agent"
	"github.com/devlink123/fuse-box/internal/audit"
	"github.com/devlink123/fuse-box/internal/pathmap"
	"github.com/devlink123/fuse-box/internal/policy"
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "audit-export" {
		runAuditExport(os.Args[2:])
		return
	}

	args := os.Args[1:]
	mode := "serve"
	if len(args) > 0 && (args[0] == "serve" || args[0] == "connect") {
		mode = args[0]
		args = args[1:]
	}

	fs := flag.NewFlagSet("fusebox-agent "+mode, flag.ExitOnError)
	var listen string
	var allowInsecureNoToken bool
	if mode == "serve" {
		fs.StringVar(&listen, "listen", "127.0.0.1:8765", "TCP address to bind (loopback by default; use a WireGuard/ZeroTier/LAN interface IP for overlay access — not 0.0.0.0 on untrusted networks)")
		fs.BoolVar(&allowInsecureNoToken, "allow-insecure-no-token", false, "Allow running without --token / FUSEBOX_TOKEN (unsafe; local debugging only)")
	}
	root := fs.String("root", ".", "Host project root directory mapped to /workspace")
	token := fs.String("token", os.Getenv("FUSEBOX_TOKEN"), "Shared tunnel Bearer authentication token")
	policyFile := fs.String("policy", "", "Optional YAML policy configuration file")
	strictPolicy := fs.Bool("strict-policy", false, "Require every pushed-down command to match allowed_templates and block inline eval")
	allowAllLocalPorts := fs.Bool("allow-all-local-ports", false, "Allow forwarding to any localhost TCP port, ignoring policy allowed_ports (source IP policy still applies)")
	var allowSources stringList
	fs.Var(&allowSources, "allow-source", "Extra CIDR or IP allowed to open the tunnel (repeatable). Private/LAN/overlay sources are already allowed by default")
	disableSessionHome := fs.Bool("disable-session-home-isolation", false, "Do not isolate pushed-down HOME/USERPROFILE/TMP per session")
	disablePkgGuard := fs.Bool("disable-pkg-guard", false, "Allow pip --user and global npm/pnpm/yarn/bun installs during task phase")
	auditDB := fs.String("audit-db", "", "Optional SQLite file path for real-time operation audit log")
	winSem := fs.Bool("windows-semantics", false, "Force Windows NTFS path/case/reserved-name rules even on POSIX hosts")
	readOnly := fs.Bool("read-only", false, "Serve workspace in read-only mode")
	filterSys := fs.Bool("filter-system-files", true, "Hide desktop.ini and Thumbs.db from directory listings")
	simRTT := fs.Duration("simulated-rtt", 0, "Artificial round-trip latency for relay testing (e.g. 100ms)")
	auditReads := fs.Bool("audit-reads", true, "Record FS read/stat/list operations in the audit log")
	var cf connectFlags
	if mode == "connect" {
		cf.register(fs)
	}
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

	if mode == "connect" {
		if err := cf.validate(*token); err != nil {
			log.Fatalf("connect: %v", err)
		}
	}
	if strings.TrimSpace(*token) == "" && !allowInsecureNoToken {
		log.Fatalf("refusing to start without --token / FUSEBOX_TOKEN (pass --allow-insecure-no-token only for local debugging)")
	}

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
	if *strictPolicy {
		polCfg.StrictTemplates = true
	}
	if *allowAllLocalPorts {
		polCfg.AllowAllLocalPorts = true
	}
	if len(allowSources) > 0 {
		for _, spec := range allowSources {
			if _, pErr := policy.ParseSourceCIDR(spec); pErr != nil {
				log.Fatalf("invalid --allow-source %q: %v", spec, pErr)
			}
		}
		polCfg.AllowedSources = append(append([]string(nil), polCfg.AllowedSources...), allowSources...)
	}
	if *disablePkgGuard {
		polCfg.ExecVenue.AllowGlobalPkgInstall = true
	}
	isolateHome := !*disableSessionHome
	if polCfg.ExecVenue.IsolateSessionHome != nil && !*disableSessionHome {
		isolateHome = *polCfg.ExecVenue.IsolateSessionHome
	} else {
		polCfg.ExecVenue.IsolateSessionHome = &isolateHome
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
		ListenAddr:             listen,
		AuthToken:              *token,
		AllowInsecureNoToken:   allowInsecureNoToken,
		Mapper:                 mapper,
		Policy:                 polEngine,
		Auditor:                auditor,
		FilterSystemFiles:      *filterSys,
		IsolateSessionHome:     &isolateHome,
		AllowGlobalPkgInstall:  polCfg.ExecVenue.AllowGlobalPkgInstall,
		ExecVenue:              &polCfg.ExecVenue,
		LargeFileGuardBytes:    polCfg.LargeFileGuardBytes,
		LargeFileGuardExtBytes: polCfg.LargeFileGuardExtBytes,
		EnableWatcher:          true,
		SimulatedRTT:           *simRTT,
		AuditReads:             auditReads,
	})
	if err != nil {
		log.Fatalf("agent init failed: %v", err)
	}
	if mode == "connect" {
		if err := runConnect(ag, cf, mapper); err != nil {
			approver.Close()
			if sqliteLogger != nil {
				_ = sqliteLogger.Close()
			}
			log.Fatalf("%v", err)
		}
		return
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
