package bashproxy

import (
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/devlink123/fuse-box/internal/protocol"
)

const (
	EnvPhase               = "FUSEBOX_PHASE"
	EnvAgentPrefixes       = "FUSEBOX_AGENT_PREFIXES"
	EnvHostLocalPrefixes   = "FUSEBOX_HOST_LOCAL_PREFIXES"
	EnvHostLocalTools      = "FUSEBOX_HOST_LOCAL_TOOLS"
	EnvContainerOnlyTools  = "FUSEBOX_CONTAINER_ONLY_TOOLS"
	EnvAllowLocalFallback  = "FUSEBOX_ALLOW_LOCAL_FALLBACK"
	DefaultSessionHomePath = "/home/sandbox"
)

type VenueKind string

const (
	VenueHost      VenueKind = "host"
	VenueContainer VenueKind = "container"
	VenueReject    VenueKind = "reject"
)

type VenueConfig struct {
	Phase                 string
	WorkspaceMount        string
	SessionHome           string
	AIAgentPrefixes       []string
	ContainerOnlyTools    []string
	ContainerOnlyPrefixes []string
	HostLocalTools        []string
	HostLocalPrefixes     []string
}

type VenueInput struct {
	Tool         string   // non-empty when invoked via PATH shim (e.g. "git", "python3"); empty for bash -c
	Argv         []string // argv tokens when available
	CommandStr   string   // raw command string when invoked as shell
	Cwd          string
	Env          []string
	HasShellMeta bool
	Directives   []string
}

type VenueDecision struct {
	Venue          VenueKind
	RejectMessage  string
	UseDirectArgv  bool
	DirectArgv     []string
	PreferredShell string // "none", "bash", "pwsh", "auto"
	Reason         string
}

var targetPathEnvKeys = map[string]struct{}{
	"VIRTUAL_ENV":       {},
	"PYTHONPATH":        {},
	"PYTHONUSERBASE":    {},
	"PIP_TARGET":        {},
	"PIP_CACHE_DIR":     {},
	"NPM_CONFIG_PREFIX": {},
	"BUN_INSTALL":       {},
	"CARGO_HOME":        {},
	"GOPATH":            {},
}

var reWindowsDrivePath = regexp.MustCompile(`^[A-Za-z]:[/\\]`)
var reWindowsCOMPort = regexp.MustCompile(`(?i)^COM[0-9]+$`)

var genericContainerFileUtils = map[string]struct{}{
	"cp": {}, "mv": {}, "cat": {}, "head": {}, "tail": {}, "diff": {},
	"sed": {}, "awk": {}, "grep": {}, "wc": {}, "sort": {}, "tee": {},
	"ls": {}, "stat": {}, "touch": {}, "mkdir": {}, "rm": {}, "tar": {},
	"gzip": {}, "gunzip": {}, "sha256sum": {}, "md5sum": {}, "cmp": {},
	"uniq": {}, "find": {}, "readlink": {}, "realpath": {}, "dirname": {}, "basename": {},
}

func DefaultVenueConfig(workspaceMount string) VenueConfig {
	ws := cleanGuestPrefix(workspaceMount)
	if ws == "" || ws == "/" {
		ws = "/workspace"
	}
	return VenueConfig{
		Phase:          "task",
		WorkspaceMount: ws,
		SessionHome:    DefaultSessionHomePath,
		AIAgentPrefixes: []string{
			"/opt/fusebox/agents",
			"/home/sandbox/.claude",
			"/home/sandbox/.codex",
			"/home/sandbox/.cursor",
			"/home/sandbox/.gemini",
			"/home/sandbox/.local/share/claude",
			"/home/sandbox/.local/share/cursor-agent",
			"/home/sandbox/.bun",
		},
		ContainerOnlyTools: []string{
			"apt", "apt-get", "apt-cache", "dpkg", "dpkg-query", "apk", "yum", "dnf",
			"systemctl", "service", "mount", "umount",
			"claude", "claude-glm", "claude-headless",
			"codex", "codex-deepseek",
			"agy", "agy-headless",
			"cursor-agent", "agent", "bakeoff-gate",
			"fusebox-logs",
		},
		ContainerOnlyPrefixes: []string{
			"/etc", "/usr", "/var", "/lib", "/lib64", "/sbin", "/bin", "/opt/fusebox",
		},
		HostLocalTools: []string{
			"openocd", "xsdb", "vivado", "dfu-util", "pyocd",
			"esptool", "esptool.py", "stm32_programmer_cli",
			"pwsh", "powershell",
		},
	}
}

func MergeVenueConfig(workspaceMount string, remote *protocol.ExecVenueConfig, env []string) VenueConfig {
	cfg := DefaultVenueConfig(workspaceMount)
	if remote != nil {
		if p := normalizePhase(remote.DefaultPhase); p != "" {
			cfg.Phase = p
		}
		if len(remote.AIAgentPrefixes) > 0 {
			cfg.AIAgentPrefixes = appendUniqueStrings(cfg.AIAgentPrefixes, remote.AIAgentPrefixes...)
		}
		if len(remote.ContainerOnlyTools) > 0 {
			cfg.ContainerOnlyTools = appendUniqueStrings(cfg.ContainerOnlyTools, remote.ContainerOnlyTools...)
		}
		if len(remote.ContainerOnlyPrefixes) > 0 {
			cfg.ContainerOnlyPrefixes = appendUniqueStrings(cfg.ContainerOnlyPrefixes, remote.ContainerOnlyPrefixes...)
		}
		if len(remote.HostLocalTools) > 0 {
			cfg.HostLocalTools = appendUniqueStrings(cfg.HostLocalTools, remote.HostLocalTools...)
		}
		if len(remote.HostLocalPrefixes) > 0 {
			cfg.HostLocalPrefixes = appendUniqueStrings(cfg.HostLocalPrefixes, remote.HostLocalPrefixes...)
		}
	}
	if p := normalizePhase(lookupEnv(env, EnvPhase)); p != "" {
		cfg.Phase = p
	}
	if v := lookupEnv(env, EnvAgentPrefixes); v != "" {
		cfg.AIAgentPrefixes = appendUniqueStrings(cfg.AIAgentPrefixes, splitListEnv(v)...)
	}
	if v := lookupEnv(env, EnvHostLocalPrefixes); v != "" {
		cfg.HostLocalPrefixes = appendUniqueStrings(cfg.HostLocalPrefixes, splitListEnv(v)...)
	}
	if v := lookupEnv(env, EnvHostLocalTools); v != "" {
		cfg.HostLocalTools = appendUniqueStrings(cfg.HostLocalTools, splitListEnv(v)...)
	}
	if v := lookupEnv(env, EnvContainerOnlyTools); v != "" {
		cfg.ContainerOnlyTools = appendUniqueStrings(cfg.ContainerOnlyTools, splitListEnv(v)...)
	}
	return cfg
}

func normalizePhase(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "setup":
		return "setup"
	case "task":
		return "task"
	default:
		return ""
	}
}

func splitListEnv(raw string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';'
	}) {
		p := strings.TrimSpace(part)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func appendUniqueStrings(dst []string, items ...string) []string {
	seen := make(map[string]struct{}, len(dst))
	for _, d := range dst {
		seen[d] = struct{}{}
	}
	for _, it := range items {
		it = strings.TrimSpace(it)
		if it == "" {
			continue
		}
		if _, ok := seen[it]; !ok {
			seen[it] = struct{}{}
			dst = append(dst, it)
		}
	}
	return dst
}

func cleanGuestPrefix(p string) string {
	p = strings.TrimSpace(filepath.ToSlash(p))
	if p == "" {
		return ""
	}
	return path.Clean("/" + strings.TrimPrefix(p, "/"))
}

func hasPathBoundaryPrefix(candidate, prefix string) bool {
	if candidate == "" || prefix == "" {
		return false
	}
	if isWindowsDriveOrUNC(prefix) {
		c := strings.ToLower(strings.ReplaceAll(candidate, `\`, `/`))
		pfx := strings.ToLower(strings.TrimRight(strings.ReplaceAll(prefix, `\`, `/`), `/`))
		return c == pfx || strings.HasPrefix(c, pfx+"/")
	}
	c := path.Clean("/" + strings.TrimPrefix(candidate, "/"))
	pfx := path.Clean("/" + strings.TrimPrefix(prefix, "/"))
	if pfx == "/" {
		return true
	}
	return c == pfx || strings.HasPrefix(c, pfx+"/")
}

func isWindowsDriveOrUNC(p string) bool {
	return reWindowsDrivePath.MatchString(p) || strings.HasPrefix(p, `\\`)
}

func isHostDeviceArg(a string) bool {
	if reWindowsCOMPort.MatchString(a) {
		return true
	}
	for _, pfx := range []string{"/dev/ttyUSB", "/dev/ttyACM", "/dev/ttyS", "/dev/bus/usb/", "/dev/hidraw"} {
		if strings.HasPrefix(a, pfx) {
			return true
		}
	}
	return false
}

func matchesAnyPrefix(val string, prefixes []string) bool {
	for _, pfx := range prefixes {
		if hasPathBoundaryPrefix(val, pfx) {
			return true
		}
	}
	return false
}

func isAgentPath(val string, cfg VenueConfig) bool {
	if matchesAnyPrefix(val, cfg.AIAgentPrefixes) {
		return true
	}
	return hasPathBoundaryPrefix(val, cfg.SessionHome)
}

func containsStringFold(list []string, target string) bool {
	for _, item := range list {
		if strings.EqualFold(item, target) {
			return true
		}
	}
	return false
}

func extractTokenPaths(tok string) []string {
	val := tok
	if idx := strings.IndexByte(tok, '='); idx > 0 && !strings.HasPrefix(tok, "=") {
		val = tok[idx+1:]
	}
	if val == "" {
		return nil
	}
	if strings.HasPrefix(val, "-I") && len(val) > 2 {
		val = val[2:]
	} else if strings.HasPrefix(val, "-L") && len(val) > 2 {
		val = val[2:]
	}
	if isWindowsDriveOrUNC(val) {
		return []string{val}
	}
	if strings.Contains(val, ":") && strings.HasPrefix(val, "/") {
		var parts []string
		for _, seg := range strings.Split(val, ":") {
			if seg != "" {
				parts = append(parts, seg)
			}
		}
		return parts
	}
	return []string{val}
}

func hasShellExpansionOrControl(s string) bool {
	if hasComplexShellSyntax(s) {
		return true
	}
	inS := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' {
			inS = !inS
			continue
		}
		if inS {
			continue
		}
		switch c {
		case '*', '?', '[', ']', '$', '~':
			return true
		}
	}
	return false
}

func prefersPowerShellCommand(tokens []string, rawCmd string) bool {
	if len(tokens) > 0 {
		exe := NormalizeCommandBinary(tokens[0])
		if exe == "pwsh" || exe == "powershell" {
			return true
		}
	}
	lower := strings.ToLower(strings.TrimSpace(rawCmd))
	for _, pfx := range []string{
		"pwsh ", "powershell ", "get-service", "get-itemproperty", "get-childitem",
		"set-itemproperty", "msbuild ", "signtool ", "pnputil ",
	} {
		if strings.HasPrefix(lower, pfx) {
			return true
		}
	}
	return strings.Contains(rawCmd, "HKLM:\\") || strings.Contains(rawCmd, "HKCU:\\")
}

// ClassifyVenue determines whether an invocation executes inside the sandbox container,
// pushes down to fusebox-agent, or fails fast due to incompatible mixed container/host paths.
func ClassifyVenue(in VenueInput, cfg VenueConfig) VenueDecision {
	if cfg.Phase == "setup" {
		return VenueDecision{Venue: VenueContainer, Reason: "setup phase"}
	}

	var tokens []string
	if in.Tool != "" {
		tokens = make([]string, 0, 1+len(in.Argv))
		tokens = append(tokens, in.Tool)
		tokens = append(tokens, in.Argv...)
	} else if len(in.Argv) > 0 {
		tokens = append([]string(nil), in.Argv...)
	} else if words, err := splitWordsRespectingQuotes(in.CommandStr); err == nil {
		tokens = words
	} else {
		tokens = simpleFields(in.CommandStr)
	}

	// Collect inline env assignments (leading VAR=val) + check process target-path env vars.
	inlineTargetEnv := make(map[string]string)
	cmdStart := 0
	for cmdStart < len(tokens) {
		tok := tokens[cmdStart]
		if eq := strings.IndexByte(tok, '='); eq > 0 && !strings.HasPrefix(tok, "-") && !strings.Contains(tok[:eq], "/") {
			inlineTargetEnv[strings.ToUpper(tok[:eq])] = tok[eq+1:]
			cmdStart++
			continue
		}
		if NormalizeCommandBinary(tok) == "env" {
			cmdStart++
			continue
		}
		break
	}

	checkTargetEnvMap := func(k, v string) bool {
		if _, isTarget := targetPathEnvKeys[strings.ToUpper(k)]; !isTarget {
			return false
		}
		for _, seg := range strings.Split(v, ":") {
			if seg != "" && isAgentPath(seg, cfg) {
				return true
			}
		}
		return false
	}

	for _, kv := range in.Env {
		if eq := strings.IndexByte(kv, '='); eq > 0 {
			if checkTargetEnvMap(kv[:eq], kv[eq+1:]) {
				return VenueDecision{Venue: VenueContainer, Reason: "target env var points to agent/session home"}
			}
		}
	}
	for k, v := range inlineTargetEnv {
		if checkTargetEnvMap(k, v) {
			return VenueDecision{Venue: VenueContainer, Reason: "inline target env var points to agent/session home"}
		}
	}

	cmdTokens := tokens
	if cmdStart < len(tokens) {
		cmdTokens = tokens[cmdStart:]
	}
	if len(cmdTokens) == 0 {
		return VenueDecision{Venue: VenueContainer, Reason: "empty command"}
	}

	exeRaw := cmdTokens[0]
	exeBase := NormalizeCommandBinary(exeRaw)

	// 1. Explicit AI agent prefix or /home/sandbox executable stays in container.
	if strings.HasPrefix(exeRaw, "/") && isAgentPath(exeRaw, cfg) {
		return VenueDecision{Venue: VenueContainer, Reason: "AI agent executable"}
	}

	// 2. Container-only tool names (apt, dpkg, systemctl, claude, codex, agy, cursor-agent).
	if containsStringFold(cfg.ContainerOnlyTools, exeBase) {
		return VenueDecision{Venue: VenueContainer, Reason: "container-only tool: " + exeBase}
	}

	// 3. Explicit container-only absolute executable (/usr/bin/python3, /etc/...), excluding /bin/bash|/bin/sh shims.
	if strings.HasPrefix(exeRaw, "/") && exeBase != "bash" && exeBase != "sh" {
		if matchesAnyPrefix(exeRaw, cfg.ContainerOnlyPrefixes) {
			return VenueDecision{Venue: VenueContainer, Reason: "explicit container executable path: " + exeRaw}
		}
	}

	var (
		hasWorkspaceRef     bool
		hasAgentRef         bool
		hasHostLocalRef     bool
		hasContainerTmpRef  bool
		tmpRefSample        string
		hasContainerOnlyRef bool
	)

	if in.Cwd != "" {
		cleanedCwd := cleanGuestPrefix(in.Cwd)
		if hasPathBoundaryPrefix(cleanedCwd, cfg.WorkspaceMount) {
			hasWorkspaceRef = true
		} else if isAgentPath(cleanedCwd, cfg) {
			hasAgentRef = true
		} else if hasPathBoundaryPrefix(cleanedCwd, "/tmp") {
			hasContainerTmpRef = true
			tmpRefSample = cleanedCwd
		} else if matchesAnyPrefix(cleanedCwd, cfg.ContainerOnlyPrefixes) {
			hasContainerOnlyRef = true
		}
	}

	if containsStringFold(cfg.HostLocalTools, exeBase) || matchesAnyPrefix(exeRaw, cfg.HostLocalPrefixes) || isWindowsDriveOrUNC(exeRaw) {
		hasHostLocalRef = true
	}

	for _, tok := range cmdTokens[1:] {
		if tok == "&&" || tok == "||" || tok == ";" || tok == "|" || tok == "&" {
			continue
		}
		for _, p := range extractTokenPaths(tok) {
			if isAgentPath(p, cfg) {
				hasAgentRef = true
			}
			if hasPathBoundaryPrefix(p, cfg.WorkspaceMount) {
				hasWorkspaceRef = true
			}
			if hasPathBoundaryPrefix(p, "/tmp") {
				hasContainerTmpRef = true
				if tmpRefSample == "" {
					tmpRefSample = p
				}
			}
			if isWindowsDriveOrUNC(p) || isHostDeviceArg(p) || matchesAnyPrefix(p, cfg.HostLocalPrefixes) {
				hasHostLocalRef = true
			}
			if strings.HasPrefix(p, "/") && !hasPathBoundaryPrefix(p, cfg.WorkspaceMount) && !hasPathBoundaryPrefix(p, "/tmp") && !isHostDeviceArg(p) {
				if matchesAnyPrefix(p, cfg.ContainerOnlyPrefixes) || hasPathBoundaryPrefix(p, "/proc") || hasPathBoundaryPrefix(p, "/sys") {
					hasContainerOnlyRef = true
				}
			}
		}
	}

	// Also inspect compound shell segments (e.g. `cd /workspace && claude ...` or `apt-get update && ...`).
	if in.Tool == "" && in.HasShellMeta {
		for _, seg := range splitCommandSegments(cmdTokens) {
			if len(seg) == 0 {
				continue
			}
			segExe := NormalizeCommandBinary(seg[0])
			if containsStringFold(cfg.ContainerOnlyTools, segExe) {
				return VenueDecision{Venue: VenueContainer, Reason: "segment uses container-only tool: " + segExe}
			}
			if containsStringFold(cfg.HostLocalTools, segExe) {
				hasHostLocalRef = true
			}
		}
	}

	// 4. Explicit target in AI agent prefix or /home/sandbox stays in container unless host-local.
	if hasAgentRef && !hasHostLocalRef {
		return VenueDecision{Venue: VenueContainer, Reason: "targets /home/sandbox or AI agent prefix"}
	}

	// 5. Host-local resource / tool always targets host (or rejects if mixing container /tmp).
	if hasHostLocalRef {
		if hasContainerTmpRef {
			return VenueDecision{
				Venue:         VenueReject,
				RejectMessage: fmt.Sprintf("fusebox: host tool %q cannot access container-only path %q; store temporary files under %s/.fusebox-tmp", exeBase, tmpRefSample, cfg.WorkspaceMount),
				Reason:        "host-local tool with container /tmp path",
			}
		}
		return buildHostDecision(in, cmdTokens, cfg, "host-local tool or device")
	}

	// 6. Pure /tmp or mixed /workspace + /tmp.
	if hasContainerTmpRef {
		if !hasWorkspaceRef {
			return VenueDecision{Venue: VenueContainer, Reason: "container /tmp operation"}
		}
		allContainerFileUtils := true
		if in.Tool != "" || !in.HasShellMeta {
			_, allContainerFileUtils = genericContainerFileUtils[exeBase]
		} else {
			for _, seg := range splitCommandSegments(cmdTokens) {
				if len(seg) == 0 {
					continue
				}
				segExe := NormalizeCommandBinary(seg[0])
				if isShellBuiltin(segExe) {
					continue
				}
				if _, ok := genericContainerFileUtils[segExe]; !ok {
					allContainerFileUtils = false
					break
				}
			}
		}
		if allContainerFileUtils {
			return VenueDecision{Venue: VenueContainer, Reason: "mixed /workspace+/tmp generic file utility stays in container via FUSE"}
		}
		return VenueDecision{
			Venue:         VenueReject,
			RejectMessage: fmt.Sprintf("fusebox: %q mixes %s with container-only path %q; move temp file into %s/.fusebox-tmp or copy with cp/cat first", exeBase, cfg.WorkspaceMount, tmpRefSample, cfg.WorkspaceMount),
			Reason:        "push-down tool with container /tmp path",
		}
	}

	// 7. Pure container-only path targets (/etc, /usr, /var, /proc, /sys) without /workspace.
	if hasContainerOnlyRef && !hasWorkspaceRef {
		return VenueDecision{Venue: VenueContainer, Reason: "container-only system path target"}
	}

	// 8. Pure /home/sandbox cwd with no /workspace target stays in container.
	if !hasWorkspaceRef && in.Cwd != "" && isAgentPath(in.Cwd, cfg) {
		return VenueDecision{Venue: VenueContainer, Reason: "cwd is inside /home/sandbox"}
	}

	// 9. Default in task phase: push down to fusebox-agent!
	return buildHostDecision(in, cmdTokens, cfg, "task phase default push-down")
}

func buildHostDecision(in VenueInput, cmdTokens []string, cfg VenueConfig, reason string) VenueDecision {
	if prefersPowerShellCommand(cmdTokens, in.CommandStr) {
		if in.Tool != "" {
			argv := append([]string{in.Tool}, in.Argv...)
			return VenueDecision{
				Venue:          VenueHost,
				UseDirectArgv:  true,
				DirectArgv:     argv,
				PreferredShell: "none",
				Reason:         reason,
			}
		}
		return VenueDecision{
			Venue:          VenueHost,
			PreferredShell: "pwsh",
			Reason:         reason,
		}
	}

	if in.Tool != "" {
		argv := append([]string{in.Tool}, in.Argv...)
		return VenueDecision{
			Venue:          VenueHost,
			UseDirectArgv:  true,
			DirectArgv:     argv,
			PreferredShell: "none",
			Reason:         reason,
		}
	}

	if len(in.Directives) == 0 && !in.HasShellMeta && !hasShellExpansionOrControl(in.CommandStr) {
		if words, err := splitWordsRespectingQuotes(in.CommandStr); err == nil && len(words) > 0 {
			// Cannot directly exec shell builtins, leading env assignments (VAR=val cmd), or `env` without a shell.
			if !isShellBuiltin(words[0]) && !isEnvAssignmentWord(words[0]) && NormalizeCommandBinary(words[0]) != "env" {
				return VenueDecision{
					Venue:          VenueHost,
					UseDirectArgv:  true,
					DirectArgv:     words,
					PreferredShell: "none",
					Reason:         reason,
				}
			}
		}
	}

	return VenueDecision{
		Venue:          VenueHost,
		PreferredShell: "bash",
		Reason:         reason,
	}
}

func isEnvAssignmentWord(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := tok[i]
		if i == 0 {
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_') {
				return false
			}
		} else if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func isShellBuiltin(cmd string) bool {
	switch cmd {
	case "cd", "export", "unset", "set", "shopt", "source", ".", "eval", "exec",
		"exit", "return", "true", "false", "test", "[", "[[", "echo", "printf",
		"read", "pwd", "alias", "unalias", "command", "builtin", "type", "which":
		return true
	default:
		return false
	}
}

func splitWordsRespectingQuotes(s string) ([]string, error) {
	var words []string
	var cur strings.Builder
	inTok, inS, inD, esc := false, false, false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if esc {
			cur.WriteByte(c)
			inTok = true
			esc = false
			continue
		}
		if c == '\\' && !inS {
			esc = true
			inTok = true
			continue
		}
		if c == '\'' && !inD {
			inS = !inS
			inTok = true
			continue
		}
		if c == '"' && !inS {
			inD = !inD
			inTok = true
			continue
		}
		if !inS && !inD && (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
			if inTok {
				words = append(words, cur.String())
				cur.Reset()
				inTok = false
			}
			continue
		}
		cur.WriteByte(c)
		inTok = true
	}
	if inS || inD || esc {
		return nil, fmt.Errorf("unterminated quote")
	}
	if inTok {
		words = append(words, cur.String())
	}
	return words, nil
}

// FilterAndClassifyGuestEnv implements the 4-category selective env passthrough policy:
//   - Category 1 (VIRTUAL_ENV, PYTHONPATH, ...): kept for host-side OS translation if not pointing to agent zone
//   - Category 2 (HOME, USER, SHELL, USERPROFILE, ...): dropped so host agent enforces restricted session HOME
//   - Category 3 (PATH, LD_*, DYLD_*, NODE_OPTIONS, PYTHONHOME, FUSEBOX_*, CLAUDE_*, ANTHROPIC_*, ...): dropped
//   - Category 4: any variable whose path value lies in /home/sandbox or an AI agent prefix is dropped
func FilterAndClassifyGuestEnv(env []string, cfg VenueConfig) map[string]string {
	out := make(map[string]string)
	for _, kv := range env {
		idx := strings.IndexByte(kv, '=')
		if idx <= 0 {
			continue
		}
		k := kv[:idx]
		v := kv[idx+1:]
		upper := strings.ToUpper(strings.TrimSpace(k))
		if upper == "" {
			continue
		}

		// Category 3: always drop guest runtime/linker/shim PATH/agent secrets.
		if upper == "PATH" || upper == "NODE_OPTIONS" || upper == "PYTHONHOME" ||
			strings.HasPrefix(upper, "LD_") || strings.HasPrefix(upper, "DYLD_") ||
			strings.HasPrefix(upper, "FUSEBOX_") || strings.HasPrefix(upper, "CLAUDE_") ||
			strings.HasPrefix(upper, "ANTHROPIC_") || strings.HasPrefix(upper, "OPENAI_") ||
			strings.HasPrefix(upper, "CODEX_") || strings.HasPrefix(upper, "CURSOR_") ||
			strings.HasPrefix(upper, "GEMINI_") {
			continue
		}

		// Category 2: drop identity/home/tmp vars so host agent supplies restricted session HOME/TMP.
		switch upper {
		case "HOME", "USER", "LOGNAME", "SHELL",
			"USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA",
			"TMPDIR", "TEMP", "TMP", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME":
			continue
		}

		// Category 4: drop any variable pointing into /home/sandbox or registered AI agent prefixes.
		if valueTargetsAgentArea(v, cfg) {
			continue
		}

		out[k] = v
	}
	return out
}

func valueTargetsAgentArea(v string, cfg VenueConfig) bool {
	if v == "" {
		return false
	}
	for _, seg := range strings.Split(v, ":") {
		if seg != "" && strings.HasPrefix(seg, "/") && isAgentPath(seg, cfg) {
			return true
		}
	}
	return false
}
