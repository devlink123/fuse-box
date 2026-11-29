package sandbox

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/devlink123/fuse-box/internal/protocol"
)

const (
	// DefaultGuestAgentGuidePath is the read-only mount path of the dynamic agent guide inside the sandbox.
	DefaultGuestAgentGuidePath = "/opt/fusebox/AGENT_GUIDE.md"
	// DefaultGuestSessionInfoPath is the read-only secret-free metadata file staged in /opt/fusebox/run.
	DefaultGuestSessionInfoPath = "/opt/fusebox/run/session-info.json"
)

const agentGuidePointerMarker = "<!-- fusebox-agent-guide -->"

// BuildSessionInfo creates the secret-free session metadata payload written to /opt/fusebox/run/session-info.json.
func BuildSessionInfo(cfg OrchestratorConfig, resolvedDriver string, caps protocol.Capabilities) protocol.SessionInfo {
	ws := cfg.GuestWorkspace
	if ws == "" {
		ws = "/workspace"
	}
	phase := cfg.Phase
	if phase == "" {
		phase = "task"
	}
	var fwds []string
	for _, f := range cfg.ForwardPorts {
		listen := f.LocalListen
		if listen == "" {
			listen = fmt.Sprintf("127.0.0.1:%d", f.RemotePort)
		}
		rHost := f.RemoteHost
		if rHost == "" {
			rHost = "127.0.0.1"
		}
		fwds = append(fwds, fmt.Sprintf("%s->%s:%d", listen, rHost, f.RemotePort))
	}
	return protocol.SessionInfo{
		SessionID:              cfg.SessionID,
		Driver:                 resolvedDriver,
		OCINetwork:             cfg.OCINetwork,
		WorkspaceMount:         ws,
		HostOS:                 caps.HostOS,
		HostArch:               caps.HostArch,
		WindowsSemantics:       caps.WindowsSemantics,
		CaseSensitive:          caps.CaseSensitive,
		SupportedShells:        append([]string(nil), caps.SupportedShells...),
		SupportsPTY:            caps.SupportsPTY,
		LargeFileGuardBytes:    caps.LargeFileGuardBytes,
		LargeFileGuardExtBytes: caps.LargeFileGuardExtBytes,
		AllowedPorts:           append([]int(nil), caps.AllowedPorts...),
		AllowAllLocalPorts:     caps.AllowAllLocalPorts,
		ForwardedPorts:         fwds,
		Phase:                  phase,
		AgentGuidePath:         DefaultGuestAgentGuidePath,
	}
}

// WriteSessionInfo stages secret-free session metadata into runDir/session-info.json.
func WriteSessionInfo(runDir string, info protocol.SessionInfo) (string, error) {
	b, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return "", err
	}
	b = append(b, '\n')
	dst := filepath.Join(runDir, "session-info.json")
	if err := os.WriteFile(dst, b, 0o644); err != nil {
		return "", err
	}
	return dst, nil
}

// RenderAgentGuide generates a concise, capability-aware operational guide staged read-only at
// /opt/fusebox/AGENT_GUIDE.md. It contains zero secrets and zero host filesystem paths.
func RenderAgentGuide(info protocol.SessionInfo) string {
	ws := info.WorkspaceMount
	if ws == "" {
		ws = "/workspace"
	}
	baseGuard := info.LargeFileGuardBytes
	if baseGuard <= 0 {
		baseGuard = protocol.DefaultLargeFileGuardBytes
	}
	hostOS := info.HostOS
	if hostOS == "" {
		hostOS = "unknown"
	}

	var b strings.Builder
	b.WriteString("# Fuse-Box Sandbox Environment\n\n")
	fmt.Fprintf(&b, "- **Workspace**: `%s` is the user's live PC repository mounted via FUSE (host OS: `%s/%s`, phase: `%s`). Use native file tools (Read/Edit/Write/Glob/Grep) and Bash directly on `%s`.\n",
		ws, hostOS, info.HostArch, info.Phase, ws)
	fmt.Fprintf(&b, "- **Session metadata**: `%s` (machine-readable capabilities, limits, ports).\n", DefaultGuestSessionInfoPath)
	b.WriteString("- **Processes**: `ps`, `kill <vpid>`, and `fusebox-logs <vpid>` operate strictly on processes started in this session.\n")
	if len(info.ForwardedPorts) > 0 {
		fmt.Fprintf(&b, "- **Forwarded ports**: %s\n", strings.Join(info.ForwardedPorts, ", "))
	}

	b.WriteString("\n## Error Recovery\n\n")
	extSummary := formatExtLimitsSummary(info.LargeFileGuardExtBytes)
	if extSummary != "" {
		fmt.Fprintf(&b, "- **`EFBIG`** (>%s base limit; %s): inspect large files with pushed-down `rg`, `head`/`tail`, or a short `python3` slice instead of reading the full file.\n",
			formatBytesHuman(baseGuard), extSummary)
	} else {
		fmt.Fprintf(&b, "- **`EFBIG`** (>%s limit): inspect large files with pushed-down `rg`, `head`/`tail`, or a short `python3` slice instead of reading the full file.\n",
			formatBytesHuman(baseGuard))
	}
	b.WriteString("- **`ESTALE`**: file changed on the user's PC after your last read; re-read before re-editing.\n")
	fmt.Fprintf(&b, "- **`exit 126` (`/tmp` + `%s` mix)**: put temporary or patch files under `%s/.fusebox-tmp` or transfer via `cp`/`cat`.\n", ws, ws)
	b.WriteString("- **`PIP_REQUIRE_VIRTUALENV=1` or blocked `pip --user` / `npm -g`**: install into the project `.venv` or local `node_modules` (or run container-side installs under `FUSEBOX_PHASE=setup`).\n")
	b.WriteString("- **`EACCES` on hardware/flash tools (`openocd`, `esptool.py`, `dfu-util`)**: requires operator approval; ask the user to approve instead of retrying.\n")

	if strings.EqualFold(hostOS, "windows") || info.WindowsSemantics {
		b.WriteString("\n## Windows Host Notes\n\n")
		b.WriteString("- Prefer direct tool invocations (`python -m pytest`, `git ...`) or `pwsh` for Windows-native inspection.\n")
		b.WriteString("- `source .venv/bin/activate && <cmd>` automatically maps to the project's Windows `.venv\\Scripts`.\n")
		b.WriteString("- Keep pushed-down commands free of Linux `/proc/*` paths and POSIX FIFOs.\n")
	}

	return b.String()
}

// WriteAgentGuide writes AGENT_GUIDE.md into stateDir and returns its host path.
func WriteAgentGuide(stateDir string, info protocol.SessionInfo) (string, error) {
	dst := filepath.Join(stateDir, "AGENT_GUIDE.md")
	if err := os.WriteFile(dst, []byte(RenderAgentGuide(info)), 0o644); err != nil {
		return "", err
	}
	return dst, nil
}

// InjectAgentGuidePointer appends a single compact context pointer to sessionHome/.claude/CLAUDE.md
// so Claude loads /opt/fusebox/AGENT_GUIDE.md on workspace/FUSE/exec errors without bloating every turn.
// It is idempotent and only touches the session-private home directory.
func InjectAgentGuidePointer(sessionHome string, info protocol.SessionInfo) error {
	claudeDir := filepath.Join(sessionHome, ".claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		return err
	}
	claudeMD := filepath.Join(claudeDir, "CLAUDE.md")
	existing, err := os.ReadFile(claudeMD)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if strings.Contains(string(existing), agentGuidePointerMarker) {
		return nil
	}
	ws := info.WorkspaceMount
	if ws == "" {
		ws = "/workspace"
	}
	pointer := fmt.Sprintf(
		"%s\nFuse-Box sandbox (`%s` -> user's `%s` PC via FUSE): read `%s` when handling `EFBIG`, `ESTALE`, `exit 126`, `PIP_REQUIRE_VIRTUALENV`, hardware-tool `EACCES`, or background process logs (`fusebox-logs`).\n",
		agentGuidePointerMarker, ws, info.HostOS, DefaultGuestAgentGuidePath,
	)
	var out strings.Builder
	if len(existing) > 0 {
		out.Write(existing)
		if existing[len(existing)-1] != '\n' {
			out.WriteByte('\n')
		}
		out.WriteByte('\n')
	}
	out.WriteString(pointer)
	return os.WriteFile(claudeMD, []byte(out.String()), 0o600)
}

func formatBytesHuman(n int64) string {
	const mib = 1024 * 1024
	const kib = 1024
	if n >= mib && n%mib == 0 {
		return fmt.Sprintf("%d MiB", n/mib)
	}
	if n >= kib && n%kib == 0 {
		return fmt.Sprintf("%d KiB", n/kib)
	}
	return fmt.Sprintf("%d bytes", n)
}

func formatExtLimitsSummary(extLimits map[string]int64) string {
	if len(extLimits) == 0 {
		return ""
	}
	bySize := make(map[int64][]string)
	for ext, sz := range extLimits {
		if sz > 0 {
			bySize[sz] = append(bySize[sz], ext)
		}
	}
	sizes := make([]int64, 0, len(bySize))
	for sz := range bySize {
		sizes = append(sizes, sz)
	}
	sort.Slice(sizes, func(i, j int) bool { return sizes[i] > sizes[j] })
	parts := make([]string, 0, len(sizes))
	for _, sz := range sizes {
		exts := bySize[sz]
		sort.Strings(exts)
		parts = append(parts, fmt.Sprintf("%s: %s", strings.Join(exts, "/"), formatBytesHuman(sz)))
	}
	return strings.Join(parts, "; ")
}
