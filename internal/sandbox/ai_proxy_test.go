package sandbox

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAIAPIProxyHeaderInjectionPathJoinAndConnectBlock(t *testing.T) {
	var gotPath, gotAuth, gotAPIKey string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotAPIKey = r.Header.Get("X-Api-Key")
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		_, _ = w.Write([]byte("data: chunk1\n\n"))
		if flusher != nil {
			flusher.Flush()
		}
		_, _ = w.Write([]byte("data: chunk2\n\n"))
	}))
	defer upstream.Close()

	proxy, err := NewAIAPIProxy(AIProxyConfig{
		Enabled:              true,
		UpstreamURL:          upstream.URL + "/api/anthropic",
		AllowPrivateUpstream: true,
		InjectHeaders: map[string]string{
			"Authorization": "Bearer REAL_HOST_SECRET",
			"X-Api-Key":     "REAL_HOST_SECRET",
		},
	})
	if err != nil {
		t.Fatalf("NewAIAPIProxy: %v", err)
	}
	defer proxy.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := proxy.ServeListener(ln); err != nil {
		t.Fatal(err)
	}

	// 1. Regular POST with placeholder token -> host strips placeholder and injects real key.
	req, _ := http.NewRequest(http.MethodPost, "http://"+ln.Addr().String()+"/v1/messages", strings.NewReader(`{"model":"test"}`))
	req.Header.Set("Authorization", "Bearer "+AIProxyManagedTokenPlaceholder)
	req.Header.Set("X-Api-Key", "container-fake")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("proxy request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, string(body))
	}
	if gotPath != "/api/anthropic/v1/messages" {
		t.Fatalf("upstream path=%q, want /api/anthropic/v1/messages", gotPath)
	}
	if gotAuth != "Bearer REAL_HOST_SECRET" || gotAPIKey != "REAL_HOST_SECRET" {
		t.Fatalf("expected injected secrets, got auth=%q apiKey=%q", gotAuth, gotAPIKey)
	}
	if !strings.Contains(string(body), "chunk1") || !strings.Contains(string(body), "chunk2") {
		t.Fatalf("unexpected SSE body: %q", string(body))
	}

	// 2. CONNECT method must be refused (405).
	connReq, _ := http.NewRequest(http.MethodConnect, "http://"+ln.Addr().String()+"/", nil)
	connResp, err := http.DefaultClient.Do(connReq)
	if err != nil {
		t.Fatalf("CONNECT request error: %v", err)
	}
	connResp.Body.Close()
	if connResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for CONNECT, got %d", connResp.StatusCode)
	}
}

func TestAIAPIProxyBlocksPrivateUnspecifiedSSRFAndPathTraversal(t *testing.T) {
	for _, blockedIP := range []string{"169.254.169.254", "0.0.0.0", "::", "224.0.0.1"} {
		ipStr := blockedIP
		proxy, err := NewAIAPIProxy(AIProxyConfig{
			Enabled:              true,
			UpstreamURL:          "http://metadata.internal/latest",
			AllowPrivateUpstream: false,
			LookupIP: func(_ context.Context, _ string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr(ipStr)}, nil
			},
		})
		if err != nil {
			t.Fatalf("NewAIAPIProxy(%s): %v", ipStr, err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			proxy.Close()
			t.Fatal(err)
		}
		if err := proxy.ServeListener(ln); err != nil {
			proxy.Close()
			t.Fatal(err)
		}

		c := &http.Client{Timeout: 5 * time.Second}
		resp, err := c.Get("http://" + ln.Addr().String() + "/meta-data")
		if err != nil {
			proxy.Close()
			t.Fatalf("get(%s): %v", ipStr, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway {
			proxy.Close()
			t.Fatalf("expected 502 for blocked IP %s, got %d: %s", ipStr, resp.StatusCode, string(body))
		}
		// Must not leak raw IP or internal DNS error to the untrusted sandbox.
		if strings.Contains(string(body), ipStr) {
			proxy.Close()
			t.Fatalf("error body leaked blocked IP %s: %s", ipStr, string(body))
		}

		// Path traversal (`..` or `%2e%2e`) must be rejected with 400.
		travReq, _ := http.NewRequest(http.MethodGet, "http://"+ln.Addr().String()+"/%2e%2e/secret", nil)
		travResp, err := c.Do(travReq)
		if err != nil {
			proxy.Close()
			t.Fatalf("traversal req: %v", err)
		}
		travResp.Body.Close()
		if travResp.StatusCode != http.StatusBadRequest {
			proxy.Close()
			t.Fatalf("expected 400 for path traversal, got %d", travResp.StatusCode)
		}
		proxy.Close()
	}
}

func TestExtractAndRewriteClaudeSettingsForProxy(t *testing.T) {
	hostClaude := t.TempDir()
	settingsRaw := `{
  "env": {
    "ANTHROPIC_BASE_URL": "https://open.bigmodel.cn/api/anthropic",
    "ANTHROPIC_AUTH_TOKEN": "SUPER_SECRET_KEY_12345",
    "ANTHROPIC_MODEL": "glm-5.3-flash"
  }
}`
	if err := os.WriteFile(filepath.Join(hostClaude, "settings.json"), []byte(settingsRaw), 0o600); err != nil {
		t.Fatal(err)
	}

	u, hdrs, err := ExtractAIProxyFromClaudeSettings(hostClaude)
	if err != nil {
		t.Fatalf("ExtractAIProxyFromClaudeSettings: %v", err)
	}
	if u != "https://open.bigmodel.cn/api/anthropic" || hdrs["Authorization"] != "Bearer SUPER_SECRET_KEY_12345" {
		t.Fatalf("unexpected extracted proxy config: url=%q hdrs=%v", u, hdrs)
	}

	sessHome := t.TempDir()
	dstClaude := filepath.Join(sessHome, ".claude")
	if _, err := SyncClaudeGlobalDir(hostClaude, dstClaude, nil); err != nil {
		t.Fatal(err)
	}
	if err := RewriteSyncedClaudeSettingsForProxy(sessHome, "http://127.0.0.1:18080"); err != nil {
		t.Fatalf("RewriteSyncedClaudeSettingsForProxy: %v", err)
	}
	rewritten, err := os.ReadFile(filepath.Join(dstClaude, "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rewritten), "SUPER_SECRET_KEY_12345") {
		t.Fatalf("real API key leaked into synced container settings.json:\n%s", string(rewritten))
	}
	var doc map[string]any
	if err := json.Unmarshal(rewritten, &doc); err != nil {
		t.Fatal(err)
	}
	envMap := doc["env"].(map[string]any)
	if envMap["ANTHROPIC_BASE_URL"] != "http://127.0.0.1:18080" || envMap["ANTHROPIC_AUTH_TOKEN"] != AIProxyManagedTokenPlaceholder || envMap["ANTHROPIC_MODEL"] != "glm-5.3-flash" {
		t.Fatalf("unexpected rewritten env: %+v", envMap)
	}
}

func TestBuildOCIRunArgsWithNetBridges(t *testing.T) {
	args := BuildOCIRunArgs(SessionSpec{
		SessionID:    "sess-nb",
		OCIRuntime:   "kiri",
		OCIImage:     "debian:bookworm-slim",
		OCINetwork:   "none",
		FUSEMountDir: "/tmp/mnt",
		ControlSock:  "/tmp/run/ctrl.sock",
		OCINetBridges: []string{
			"127.0.0.1:18080=/opt/fusebox/run/ai-proxy.sock",
			"127.0.0.1:5173=/opt/fusebox/run/fwd-0.sock",
		},
	}, "fusebox-sess-nb", "/tmp/seccomp.json", "/tmp/shims")

	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--network none",
		"--cap-drop ALL",
		"--read-only",
		"/opt/fusebox/shims/proxy-bash --net-bridge 127.0.0.1:18080=/opt/fusebox/run/ai-proxy.sock 127.0.0.1:5173=/opt/fusebox/run/fwd-0.sock",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %q in OCI args:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "sleep infinity") {
		t.Fatalf("net-bridge mode should replace sleep infinity:\n%s", joined)
	}
}
