package audit

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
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
	blockInline := true
	polCfg.BlockInlineEval = &blockInline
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

func TestScrubSecretsBase64SlashValues(t *testing.T) {
	const awsSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	const awsSecretPlus = "abcd+EFGH/ijkl+MNOP/qrst+UVWX/yz0123456=="

	for _, in := range []string{
		"AWS_SECRET_ACCESS_KEY=" + awsSecret + " aws s3 ls",
		"export AWS_SECRET_ACCESS_KEY=" + awsSecret,
		"AWS_SECRET_ACCESS_KEY=" + awsSecret + "; echo done",
		`AWS_SECRET_ACCESS_KEY="` + awsSecret + `" aws s3 ls`,
		"AWS_SECRET_ACCESS_KEY=" + awsSecretPlus + " aws s3 ls",
	} {
		out := ScrubSecrets(in)
		for _, leak := range []string{"wJalr", "K7MDENG", "bPxRfiCYEXAMPLEKEY", "abcd+EFGH", "qrst+UVWX", "yz0123456"} {
			if strings.Contains(out, leak) {
				t.Errorf("ScrubSecrets(%q) = %q leaked %q", in, out, leak)
			}
		}
		if !strings.Contains(out, "AWS_SECRET_ACCESS_KEY=") || !strings.Contains(out, "[REDACTED]") {
			t.Errorf("ScrubSecrets(%q) = %q: expected name preserved + [REDACTED]", in, out)
		}
	}
	if got := ScrubSecrets("AWS_SECRET_ACCESS_KEY=" + awsSecret + " aws s3 ls"); got != "AWS_SECRET_ACCESS_KEY=[REDACTED] aws s3 ls" {
		t.Errorf("unexpected scrub shape: %q", got)
	}

	// Non-secret args / ordinary file paths must be untouched.
	for _, keep := range []string{
		"go test ./internal/audit/... -run Foo",
		"cat /workspace/src/a+b/c=d.txt",
		"cp --target-directory=/workspace/out/dir /workspace/in/file.txt",
		"make OUT=/workspace/build/output.bin",
	} {
		if got := ScrubSecrets(keep); got != keep {
			t.Errorf("ScrubSecrets(%q) altered non-secret input: %q", keep, got)
		}
	}
}

func TestAuditSchemaMigrationAndNewColumns(t *testing.T) {
	legacyDDL := `
CREATE TABLE audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_unix_ms INTEGER NOT NULL,
    ts_iso TEXT NOT NULL,
    session_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    category TEXT NOT NULL,
    operation TEXT NOT NULL,
    path TEXT NOT NULL DEFAULT '',
    command TEXT NOT NULL DEFAULT '',
    result TEXT NOT NULL,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT ''
);`
	dbPath := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(legacyDDL); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	logger, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()

	logger.Record(agent.AuditEvent{
		Timestamp: time.Now(), SessionID: "m1", DeviceID: "dev",
		Category: "fs", Operation: "fs.stat", Path: "/a", Result: "ok",
		Bytes: 42, Errno: "", Detail: "probe",
	})
	rows, err := logger.QueryRecent("m1", 5)
	if err != nil || len(rows) != 1 || rows[0].Bytes != 42 || rows[0].Detail != "probe" {
		t.Fatalf("migrated columns: %+v err=%v", rows, err)
	}

	sum, err := logger.Summarize()
	if err != nil || sum.TotalEvents != 1 {
		t.Fatalf("Summarize: %+v err=%v", sum, err)
	}
	if !strings.Contains(FormatSummaryTable(sum), "fs.stat") {
		t.Fatalf("summary table: %s", FormatSummaryTable(sum))
	}
}

func TestAgentAuditReportNotification(t *testing.T) {
	logger, err := Open(filepath.Join(t.TempDir(), "report.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()

	root := t.TempDir()
	mapper, err := pathmap.NewMapper(pathmap.Config{
		WorkspacePrefix: "/workspace", HostRoot: root, CaseSensitive: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := agent.New(agent.Config{
		ListenAddr: "127.0.0.1:0", AuthToken: "audit-tok", Mapper: mapper, Auditor: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := ag.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	client := transport.NewClient(transport.ClientConfig{
		URL: "ws://" + addr + protocol.TunnelPath, AuthToken: "audit-tok",
	})
	if err := client.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	var openResp protocol.SessionOpenResponse
	if err := client.Call(context.Background(), "sess-rpt", "", protocol.MethodSessionOpen, protocol.SessionOpenRequest{
		SessionID: "sess-rpt",
	}, &openResp); err != nil {
		t.Fatal(err)
	}

	_ = client.Notify(context.Background(), "sess-rpt", protocol.MethodAuditReport, protocol.AuditReportNotification{
		Category:  "sys",
		Operation: "sys.virtual_cmd",
		Command:   "uname -a",
		Detail:    "exit=0",
		Bytes:     16,
	})

	time.Sleep(50 * time.Millisecond)
	rows, err := logger.QueryRecent("sess-rpt", 5)
	if err != nil {
		t.Fatalf("QueryRecent: %v", err)
	}
	var saw bool
	for _, r := range rows {
		if r.Operation == "sys.virtual_cmd" && r.Bytes == 16 && r.Detail == "exit=0" {
			saw = true
			break
		}
	}
	if !saw {
		t.Fatalf("expected sys.virtual_cmd audit row, got: %+v", rows)
	}
}

func TestLiveAgentServeExecLinkAndAudit(t *testing.T) {
	hostRoot := filepath.Join(t.TempDir(), "HostSecretWsRoot")
	if err := os.MkdirAll(hostRoot, 0755); err != nil {
		t.Fatal(err)
	}
	mapper, err := pathmap.NewMapper(pathmap.DefaultHostConfig(hostRoot))
	if err != nil {
		t.Fatal(err)
	}
	pol := policy.NewEngine(policy.DefaultConfig(), nil)
	dbPath := filepath.Join(t.TempDir(), "live-agent.db")
	logger, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()

	baseSessDir := filepath.Join(t.TempDir(), "agent-sess")
	ag, err := agent.New(agent.Config{
		ListenAddr:         "127.0.0.1:0",
		AuthToken:          "live-win-tok",
		Mapper:             mapper,
		Policy:             pol,
		Auditor:            logger,
		SessionHomeBaseDir: baseSessDir,
		ExecVenue: &protocol.ExecVenueConfig{
			DefaultPhase: "task",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := ag.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	var (
		mu      sync.Mutex
		outputs = make(map[string]string)
		exits   = make(map[string]chan protocol.ExecExitNotification)
	)
	registerExec := func(id string) chan protocol.ExecExitNotification {
		mu.Lock()
		defer mu.Unlock()
		ch := exits[id]
		if ch == nil {
			ch = make(chan protocol.ExecExitNotification, 1)
			exits[id] = ch
		}
		return ch
	}

	client := transport.NewClient(transport.ClientConfig{
		URL:       "ws://" + addr + protocol.TunnelPath,
		AuthToken: "live-win-tok",
		NotificationHandler: func(env *protocol.Envelope) {
			switch env.Method {
			case protocol.MethodExecOutput:
				var out protocol.ExecOutputNotification
				if json.Unmarshal(env.Params, &out) == nil {
					mu.Lock()
					outputs[out.ExecID] += string(out.Data)
					mu.Unlock()
				}
			case protocol.MethodExecExit:
				var ex protocol.ExecExitNotification
				if json.Unmarshal(env.Params, &ex) == nil {
					mu.Lock()
					ch := exits[ex.ExecID]
					if ch == nil {
						ch = make(chan protocol.ExecExitNotification, 1)
						exits[ex.ExecID] = ch
					}
					mu.Unlock()
					ch <- ex
				}
			}
		},
	})
	if err := client.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	const sessID = "live-sess-1"
	var openResp protocol.SessionOpenResponse
	if err := client.Call(context.Background(), sessID, "", protocol.MethodSessionOpen, protocol.SessionOpenRequest{
		SessionID:      sessID,
		WorkspaceMount: "/workspace",
	}, &openResp); err != nil {
		t.Fatalf("session.open: %v", err)
	}
	if openResp.Capabilities.ExecVenue == nil || openResp.Capabilities.ExecVenue.DefaultPhase != "task" {
		t.Fatalf("expected Capabilities.ExecVenue, got %+v", openResp.Capabilities.ExecVenue)
	}

	// FS create + write_at + flush + close + link + stat
	var cResp protocol.CreateResponse
	if err := client.Call(context.Background(), sessID, "", protocol.MethodFSCreate, protocol.CreateRequest{
		Path: "/src.txt",
		Mode: 0644,
		Excl: true,
	}, &cResp); err != nil {
		t.Fatalf("fs.create: %v", err)
	}
	var wResp protocol.WriteAtResponse
	if err := client.Call(context.Background(), sessID, "", protocol.MethodFSWriteAt, protocol.WriteAtRequest{
		HandleID: cResp.HandleID,
		Offset:   0,
		Data:     []byte("LIVE_LINK_DATA"),
	}, &wResp); err != nil || wResp.Written != len("LIVE_LINK_DATA") {
		t.Fatalf("fs.write_at: err=%v resp=%+v", err, wResp)
	}
	if err := client.Call(context.Background(), sessID, "", protocol.MethodFSFlush, protocol.HandleRequest{HandleID: cResp.HandleID}, &struct{}{}); err != nil {
		t.Fatalf("fs.flush: %v", err)
	}
	if err := client.Call(context.Background(), sessID, "", protocol.MethodFSClose, protocol.HandleRequest{HandleID: cResp.HandleID}, &struct{}{}); err != nil {
		t.Fatalf("fs.close: %v", err)
	}
	var lAttr protocol.FileAttr
	if err := client.Call(context.Background(), sessID, "", protocol.MethodFSLink, protocol.LinkRequest{
		OldPath: "/src.txt",
		NewPath: "/hardlink.txt",
	}, &lAttr); err != nil {
		t.Fatalf("fs.link: %v", err)
	}
	var stAttr protocol.FileAttr
	if err := client.Call(context.Background(), sessID, "", protocol.MethodFSStat, protocol.StatRequest{
		Path: "/hardlink.txt",
	}, &stAttr); err != nil || stAttr.Size != int64(len("LIVE_LINK_DATA")) {
		t.Fatalf("fs.stat hardlink: err=%v attr=%+v", err, stAttr)
	}

	// Exec with shell="none" validating isolated HOME/USERPROFILE/TMP and PIP_REQUIRE_VIRTUALENV.
	runExec := func(req protocol.ExecStartRequest) (int, string) {
		var sResp protocol.ExecStartResponse
		if err := client.Call(context.Background(), sessID, "", protocol.MethodExecStart, req, &sResp); err != nil {
			t.Fatalf("exec.start %+v: %v", req, err)
		}
		ch := registerExec(sResp.ExecID)
		select {
		case ex := <-ch:
			mu.Lock()
			out := outputs[sResp.ExecID]
			mu.Unlock()
			return ex.ExitCode, out
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for exec %s", sResp.ExecID)
			return -1, ""
		}
	}

	wantSessHome := filepath.Join(baseSessDir, sessID, "home")
	if runtime.GOOS == "windows" {
		rc, out := runExec(protocol.ExecStartRequest{
			Command: "cmd /c echo %USERPROFILE% %TMP% %PIP_REQUIRE_VIRTUALENV%",
			Argv:    []string{"cmd", "/c", "echo", "%USERPROFILE%", "%TMP%", "%PIP_REQUIRE_VIRTUALENV%"},
			Cwd:     "/",
			Shell:   "none",
		})
		fields := strings.Fields(out)
		if rc != 0 || len(fields) != 3 || !strings.EqualFold(fields[0], wantSessHome) || !strings.EqualFold(fields[1], filepath.Join(baseSessDir, sessID, "tmp")) || fields[2] != "1" {
			t.Fatalf("windows shell=none isolated env mismatch rc=%d out=%q wantHome=%q", rc, out, wantSessHome)
		}
		if hostProfile := os.Getenv("USERPROFILE"); hostProfile != "" && strings.EqualFold(fields[0], hostProfile) {
			t.Fatalf("real host USERPROFILE leaked into isolated exec env: %q", out)
		}

		rcPw, outPw := runExec(protocol.ExecStartRequest{
			Command: "Write-Output $env:USERPROFILE",
			Cwd:     "/",
			Shell:   "pwsh",
		})
		if rcPw != 0 || !strings.Contains(outPw, wantSessHome) {
			t.Fatalf("windows shell=pwsh mismatch rc=%d out=%q wantHome=%q", rcPw, outPw, wantSessHome)
		}
	} else {
		rc, out := runExec(protocol.ExecStartRequest{
			Command: "sh -c 'printf \"%s|%s\" \"$HOME\" \"$PIP_REQUIRE_VIRTUALENV\"'",
			Argv:    []string{"sh", "-c", `printf "%s|%s" "$HOME" "$PIP_REQUIRE_VIRTUALENV"`},
			Cwd:     "/",
			Shell:   "none",
		})
		if rc != 0 || !strings.Contains(out, wantSessHome+"|1") {
			t.Fatalf("posix shell=none isolated env mismatch rc=%d out=%q", rc, out)
		}
	}

	// Verify audit rows have zero hostRoot leak.
	rows, err := logger.QueryRecent(sessID, 30)
	if err != nil || len(rows) < 4 {
		t.Fatalf("QueryRecent: err=%v len=%d", err, len(rows))
	}
	for _, r := range rows {
		joined := strings.ToLower(r.Path + " " + r.Command + " " + r.Error + " " + r.Detail)
		if strings.Contains(joined, "hostsecretwsroot") {
			t.Fatalf("host root leaked into audit row: %+v", r)
		}
	}
}
