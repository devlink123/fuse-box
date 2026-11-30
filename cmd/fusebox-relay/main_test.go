package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/devlink123/fuse-box/internal/transport"
	"github.com/gorilla/websocket"
)

func TestParseServeArgsValidation(t *testing.T) {
	if _, err := parseServeArgs([]string{"--tls-cert", "a.pem"}); err == nil {
		t.Fatalf("expected error when --tls-cert set without --tls-key")
	}
	if _, err := parseServeArgs([]string{"--tls=false", "--tls-cert", "a.pem", "--tls-key", "k.pem"}); err == nil {
		t.Fatalf("expected error when --tls=false combined with --tls-cert")
	}
	if _, err := parseServeArgs([]string{"--grace-period", "0s"}); err == nil {
		t.Fatalf("expected error for non-positive grace period")
	}
	opts, err := parseServeArgs([]string{"--agent-listen", "0.0.0.0:9000", "--attach-listen", "127.0.0.1:9001", "--token", "abc"})
	if err != nil {
		t.Fatalf("valid args failed: %v", err)
	}
	if opts.AgentListen != "0.0.0.0:9000" || opts.AttachListen != "127.0.0.1:9001" || opts.AuthToken != "abc" {
		t.Fatalf("unexpected parsed opts: %+v", opts)
	}
}

func TestLoadDeviceTokensFileFormats(t *testing.T) {
	dir := t.TempDir()

	// JSON format
	jsonPath := filepath.Join(dir, "tokens.json")
	if err := os.WriteFile(jsonPath, []byte(`{"macbook":"tok1","win-pc/repo-a":"tok2"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadDeviceTokensFile(jsonPath)
	if err != nil {
		t.Fatalf("load JSON tokens: %v", err)
	}
	if got["macbook"] != "tok1" || got["win-pc/repo-a"] != "tok2" {
		t.Fatalf("unexpected JSON tokens: %+v", got)
	}

	// Line format with comments
	linePath := filepath.Join(dir, "tokens.txt")
	if err := os.WriteFile(linePath, []byte("# comment\n\nmacbook = tokA\nwin-pc/repo-b=tokB\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got2, err := loadDeviceTokensFile(linePath)
	if err != nil {
		t.Fatalf("load line tokens: %v", err)
	}
	if got2["macbook"] != "tokA" || got2["win-pc/repo-b"] != "tokB" {
		t.Fatalf("unexpected line tokens: %+v", got2)
	}

	// Invalid key rejected
	badPath := filepath.Join(dir, "bad.txt")
	if err := os.WriteFile(badPath, []byte("../evil=tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDeviceTokensFile(badPath); err == nil {
		t.Fatalf("expected invalid key to be rejected")
	}

	// Empty token rejected
	emptyPath := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(emptyPath, []byte("macbook=\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDeviceTokensFile(emptyPath); err == nil {
		t.Fatalf("expected empty token to be rejected")
	}
}

func TestRunListTableAndJSON(t *testing.T) {
	r, err := transport.NewRelay(transport.RelayConfig{
		AgentListenAddr:  "127.0.0.1:0",
		AttachListenAddr: "127.0.0.1:0",
		AuthToken:        "list-tok",
		PingInterval:     -1,
	})
	if err != nil {
		t.Fatalf("NewRelay: %v", err)
	}
	agentAddr, attachAddr, err := r.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	// Empty list output
	var emptyOut bytes.Buffer
	if err := runList([]string{"--attach-addr", attachAddr, "--token", "list-tok"}, &emptyOut); err != nil {
		t.Fatalf("runList empty: %v", err)
	}
	if !strings.Contains(emptyOut.String(), "no agents connected") {
		t.Fatalf("unexpected empty output: %q", emptyOut.String())
	}

	// Connect an agent
	hdr := http.Header{
		"Authorization":       []string{"Bearer list-tok"},
		"X-Fusebox-Device":    []string{"laptop"},
		"X-Fusebox-Workspace": []string{"demo"},
	}
	conn, _, err := (&websocket.Dialer{Subprotocols: []string{protocol.Subprotocol}}).Dial("ws://"+agentAddr+protocol.RelayAgentPath, hdr)
	if err != nil {
		t.Fatalf("dial agent: %v", err)
	}
	defer conn.Close()

	var tableOut bytes.Buffer
	if err := runList([]string{"--attach-addr", "http://" + attachAddr, "--token", "list-tok"}, &tableOut); err != nil {
		t.Fatalf("runList table: %v", err)
	}
	if !strings.Contains(tableOut.String(), "laptop/demo") || !strings.Contains(tableOut.String(), "online") {
		t.Fatalf("unexpected table output: %q", tableOut.String())
	}

	var jsonOut bytes.Buffer
	if err := runList([]string{"--attach-addr", attachAddr, "--token", "list-tok", "--json"}, &jsonOut); err != nil {
		t.Fatalf("runList json: %v", err)
	}
	var parsed []transport.RelayTargetStatus
	if err := json.Unmarshal(jsonOut.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal json list: %v", err)
	}
	if len(parsed) != 1 || parsed[0].Target != "laptop/demo" {
		t.Fatalf("unexpected json list: %+v", parsed)
	}
}

func TestRunListOverUnixSocket(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "relay-list.sock")
	r, err := transport.NewRelay(transport.RelayConfig{
		AgentListenAddr:  "127.0.0.1:0",
		AttachListenAddr: "unix://" + sockPath,
		AuthToken:        "unix-tok",
		PingInterval:     -1,
	})
	if err != nil {
		t.Fatalf("NewRelay: %v", err)
	}
	if _, _, err := r.Start(); err != nil {
		t.Skipf("unix socket unavailable: %v", err)
	}
	defer r.Close()

	var out bytes.Buffer
	if err := runList([]string{"--attach-addr", "unix://" + sockPath, "--token", "unix-tok"}, &out); err != nil {
		t.Fatalf("runList unix: %v", err)
	}
	if !strings.Contains(out.String(), "no agents connected") {
		t.Fatalf("unexpected unix list output: %q", out.String())
	}
}
