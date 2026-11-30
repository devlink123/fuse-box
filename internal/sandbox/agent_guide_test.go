package sandbox

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/devlink123/fuse-box/internal/protocol"
)

func TestBuildSessionInfoGuideAndPointerInjection(t *testing.T) {
	caps := protocol.Capabilities{
		HostOS:                 "windows",
		HostArch:               "amd64",
		WindowsSemantics:       true,
		SupportedShells:        []string{"pwsh", "cmd"},
		LargeFileGuardBytes:    1024 * 1024,
		LargeFileGuardExtBytes: protocol.DefaultLargeFileGuardExtBytes(),
		AllowedPorts:           []int{3000, 5173},
	}
	info := BuildSessionInfo(OrchestratorConfig{
		SessionID:      "sess-guide",
		GuestWorkspace: "/workspace",
		Phase:          "task",
		OCINetwork:     "none",
		ForwardPorts:   []PortForwardRule{{LocalListen: "127.0.0.1:5173", RemoteHost: "127.0.0.1", RemotePort: 5173}},
	}, "kiri", caps)

	tmp := t.TempDir()
	infoPath, err := WriteSessionInfo(tmp, info)
	if err != nil {
		t.Fatalf("WriteSessionInfo: %v", err)
	}
	raw, err := os.ReadFile(infoPath)
	if err != nil {
		t.Fatal(err)
	}
	var roundTrip protocol.SessionInfo
	if err := json.Unmarshal(raw, &roundTrip); err != nil {
		t.Fatalf("unmarshal session-info.json: %v", err)
	}
	if roundTrip.HostOS != "windows" || roundTrip.Driver != "kiri" || len(roundTrip.ForwardedPorts) != 1 {
		t.Fatalf("unexpected round-trip SessionInfo: %+v", roundTrip)
	}

	guide := RenderAgentGuide(info)
	for _, want := range []string{
		"/workspace",
		"session-info.json",
		"fusebox-logs",
		"EFBIG",
		"10 MiB",
		"ESTALE",
		"exit 126",
		"PIP_REQUIRE_VIRTUALENV=1",
		"Windows Host Notes",
		".venv\\Scripts",
	} {
		if !strings.Contains(guide, want) {
			t.Errorf("guide missing %q:\n%s", want, guide)
		}
	}

	// Linux host omits Windows Host Notes.
	linuxInfo := info
	linuxInfo.HostOS = "linux"
	linuxInfo.WindowsSemantics = false
	if strings.Contains(RenderAgentGuide(linuxInfo), "Windows Host Notes") {
		t.Fatalf("Linux guide should not contain Windows Host Notes")
	}

	// InjectAgentGuidePointer is idempotent and preserves existing CLAUDE.md content.
	home := t.TempDir()
	claudeDir := filepath.Join(home, ".claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(claudeDir, "CLAUDE.md"), []byte("Existing rules.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := InjectAgentGuidePointer(home, info); err != nil {
		t.Fatal(err)
	}
	if err := InjectAgentGuidePointer(home, info); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(filepath.Join(claudeDir, "CLAUDE.md"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(after), agentGuidePointerMarker) != 1 || !strings.Contains(string(after), "Existing rules.") {
		t.Fatalf("unexpected injected CLAUDE.md:\n%s", string(after))
	}
}
